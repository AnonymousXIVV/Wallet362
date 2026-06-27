<?php
declare(strict_types=1);

/**
 * POST /api/client/kyc
 *
 * Multipart form upload of one or more KYC documents. The request must use
 * `Content-Type: multipart/form-data`; each file part's name must be one of:
 *   id_front, id_back, selfie, poa
 * Mapping to kyc_documents.kind:
 *   id_front → ID_FRONT
 *   id_back  → ID_BACK
 *   selfie   → SELFIE
 *   poa      → POA
 *
 * Files are stored under storage/uploads/kyc/{user_id}/ with a ULID-prefixed
 * name. The path is relative-to-storage and recorded in kyc_documents.
 * Files themselves never sit under the web root and are served only via the
 * authenticated admin file endpoint.
 *
 * Side-effect: every successful upload bumps users.kyc_status to 'Under Review'
 * (unless the user is already 'Approved', in which case re-submission would be
 * suspicious; we 409 to make the client display a clear message).
 *
 * 200: {
 *   uploaded: [{ id, kind, uploaded_at }, ...],
 *   kyc_status: 'Under Review'
 * }
 * 400: no files / unrecognised kind / file too large / mime type rejected
 * 401: missing or expired token
 * 403: account suspended/blocked
 * 409: kyc_status is already Approved (re-submission must be admin-driven)
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

const CIQ_KYC_MAX_BYTES   = 8 * 1024 * 1024;          // 8 MB per file
const CIQ_KYC_ALLOWED_MIME = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
const CIQ_KYC_KIND_MAP    = [
    'id_front' => 'ID_FRONT',
    'id_back'  => 'ID_BACK',
    'selfie'   => 'SELFIE',
    'poa'      => 'POA',
];

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

// Re-submission while Approved is suspicious — admin must reset the status
// first (no endpoint for that yet, by design).
if ($user['kyc_status'] === 'Approved') {
    ciq_error('already_approved', 'KYC is already approved on this account', 409);
}

if (empty($_FILES)) {
    ciq_error('bad_request', 'no files were uploaded', 400);
}

// --- Validate every uploaded file BEFORE persisting any of them -----------
$accepted = [];          // [['kind' => 'ID_FRONT', 'tmp' => ..., 'ext' => 'jpg'], ...]
foreach ($_FILES as $field => $info) {
    if (!isset(CIQ_KYC_KIND_MAP[$field])) {
        ciq_error('bad_request', "unknown file field: $field (allowed: " . implode(', ', array_keys(CIQ_KYC_KIND_MAP)) . ")", 400);
    }
    if (!is_array($info) || ($info['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        ciq_error('bad_request', "upload failed for field: $field", 400);
    }
    $size = (int)($info['size'] ?? 0);
    if ($size <= 0)                  { ciq_error('bad_request', "$field is empty", 400); }
    if ($size > CIQ_KYC_MAX_BYTES)   { ciq_error('bad_request', "$field exceeds 8 MB", 400); }

    $tmp  = (string)($info['tmp_name'] ?? '');
    if (!is_uploaded_file($tmp)) {
        ciq_error('bad_request', "upload not received for $field", 400);
    }

    // Sniff MIME server-side (don't trust the client header).
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime  = $finfo->file($tmp) ?: 'application/octet-stream';
    if (!in_array($mime, CIQ_KYC_ALLOWED_MIME, true)) {
        ciq_error('bad_request', "$field has unsupported type: $mime", 400);
    }

    $ext = match ($mime) {
        'image/jpeg'      => 'jpg',
        'image/png'       => 'png',
        'image/webp'      => 'webp',
        'application/pdf' => 'pdf',
    };

    $accepted[] = [
        'kind' => CIQ_KYC_KIND_MAP[$field],
        'tmp'  => $tmp,
        'ext'  => $ext,
        'mime' => $mime,
        'size' => $size,
    ];
}

// --- Persist files, then write rows in one DB transaction ------------------
$now    = gmdate('Y-m-d\TH:i:s\Z');
$userId = $user['id'];

// storage/uploads/kyc/{userId}/
$relDir = 'uploads/kyc/' . $userId;
$absDir = CIQ_STORAGE . '/' . $relDir;
if (!is_dir($absDir) && !@mkdir($absDir, 0775, true) && !is_dir($absDir)) {
    ciq_error('internal_error', 'unable to create upload directory', 500);
}

$movedFiles = [];        // for rollback on failure
$pdo->beginTransaction();
try {
    $uploaded = [];
    foreach ($accepted as $file) {
        $docId   = Ulid::generate();
        $relPath = $relDir . '/' . $docId . '.' . $file['ext'];
        $absPath = CIQ_STORAGE . '/' . $relPath;
        if (!@move_uploaded_file($file['tmp'], $absPath)) {
            throw new \RuntimeException("failed to store {$file['kind']}");
        }
        @chmod($absPath, 0640);
        $movedFiles[] = $absPath;

        $pdo->prepare(
            'INSERT INTO kyc_documents (id, user_id, kind, storage_path, uploaded_at)
             VALUES (:id, :uid, :kind, :path, :now)'
        )->execute([
            ':id'   => $docId,
            ':uid'  => $userId,
            ':kind' => $file['kind'],
            ':path' => $relPath,
            ':now'  => $now,
        ]);

        $uploaded[] = [
            'id'          => $docId,
            'kind'        => $file['kind'],
            'uploaded_at' => $now,
        ];
    }

    // Bump status to Under Review (no-op if it already is). 'Failed' rolls
    // back to 'Under Review' on re-submission so the admin queue picks it up.
    $pdo->prepare(
        "UPDATE users
            SET kyc_status = 'Under Review',
                updated_at = :now
          WHERE id = :id
            AND kyc_status IN ('Not Submitted','Under Review','Failed')"
    )->execute([':now' => $now, ':id' => $userId]);

    AuditLog::record([
        'action'         => 'client.kyc_submit',
        'target_user_id' => $userId,
        'after'          => [
            'count'      => count($uploaded),
            'kinds'      => array_map(fn($u) => $u['kind'], $uploaded),
            'kyc_status' => 'Under Review',
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    foreach ($movedFiles as $p) @unlink($p);
    throw $e;
}

\CIQ\Lib\AdminNotify::emitForUser(
    $userId,
    'kyc',
    "KYC submitted by {$user['name']}",
    count($uploaded) . ' document(s) uploaded; awaiting review',
    'kyc',
    $userId
);

ciq_json([
    'uploaded'   => $uploaded,
    'kyc_status' => 'Under Review',
]);
