<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/kyc
 *
 * Upload KYC documents on behalf of a client (admin preview / CRM).
 * Same multipart fields as client submit: id_front, id_back, selfie, poa.
 *
 * File I/O is done BEFORE the transaction so the write lock is held only
 * during the brief DB inserts — this prevents "database is locked" errors
 * that occurred when move_uploaded_file() ran inside a long transaction.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\AdminNotify;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

const CIQ_KYC_MAX_BYTES   = 8 * 1024 * 1024;
const CIQ_KYC_ALLOWED_MIME = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];
const CIQ_KYC_KIND_MAP    = [
    'id_front' => 'ID_FRONT',
    'id_back'  => 'ID_BACK',
    'selfie'   => 'SELFIE',
    'poa'      => 'POA',
];

$actor  = AuthGuard::requireAdmin();
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

if ($user['kyc_status'] === 'Approved') {
    ciq_error('already_approved', 'KYC is already approved on this account', 409);
}

if (empty($_FILES)) {
    ciq_error('bad_request', 'no files were uploaded', 400);
}

// ── Validate uploads first (before any I/O) ──────────────────────────────────
$accepted = [];
foreach ($_FILES as $field => $info) {
    if (!isset(CIQ_KYC_KIND_MAP[$field])) {
        ciq_error('bad_request', "unknown file field: $field", 400);
    }
    if (!is_array($info) || ($info['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        ciq_error('bad_request', "upload failed for field: $field", 400);
    }
    $size = (int)($info['size'] ?? 0);
    if ($size <= 0 || $size > CIQ_KYC_MAX_BYTES) {
        ciq_error('bad_request', "$field is empty or exceeds 8 MB", 400);
    }
    $tmp = (string)($info['tmp_name'] ?? '');
    if (!is_uploaded_file($tmp)) {
        ciq_error('bad_request', "upload not received for $field", 400);
    }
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
    $accepted[] = ['kind' => CIQ_KYC_KIND_MAP[$field], 'tmp' => $tmp, 'ext' => $ext];
}

$now    = gmdate('Y-m-d\TH:i:s\Z');
$relDir = 'uploads/kyc/' . $userId;
$absDir = CIQ_STORAGE . '/' . $relDir;
if (!is_dir($absDir) && !@mkdir($absDir, 0775, true) && !is_dir($absDir)) {
    ciq_error('internal_error', 'unable to create upload directory', 500);
}

// ── Move files to permanent storage BEFORE opening the transaction ────────────
// Doing file I/O inside a SQLite transaction holds the write lock for the
// duration of the slow disk operation, which causes "database is locked"
// errors under concurrent requests. Files are moved first; if the DB step
// subsequently fails, moved files are cleaned up in the catch block.
$movedFiles = [];
foreach ($accepted as &$file) {
    $docId   = Ulid::generate();
    $relPath = $relDir . '/' . $docId . '.' . $file['ext'];
    $absPath = CIQ_STORAGE . '/' . $relPath;
    if (!@move_uploaded_file($file['tmp'], $absPath)) {
        foreach ($movedFiles as $p) @unlink($p);
        ciq_error('internal_error', "failed to store {$file['kind']}", 500);
    }
    @chmod($absPath, 0640);
    $movedFiles[] = $absPath;
    $file['docId']   = $docId;
    $file['relPath'] = $relPath;
}
unset($file);

// ── Quick DB-only transaction (no file I/O inside) ───────────────────────────
$pdo      = Db::pdo();
$uploaded = [];
$pdo->beginTransaction();
try {
    foreach ($accepted as $file) {
        $pdo->prepare(
            'INSERT INTO kyc_documents (id, user_id, kind, storage_path, uploaded_at)
             VALUES (:id, :uid, :kind, :path, :now)'
        )->execute([
            ':id'   => $file['docId'],
            ':uid'  => $userId,
            ':kind' => $file['kind'],
            ':path' => $file['relPath'],
            ':now'  => $now,
        ]);
        $uploaded[] = ['id' => $file['docId'], 'kind' => $file['kind'], 'uploaded_at' => $now];
    }

    $pdo->prepare(
        "UPDATE users SET kyc_status = 'Under Review', updated_at = :now
          WHERE id = :id AND kyc_status IN ('Not Submitted','Under Review','Failed')"
    )->execute([':now' => $now, ':id' => $userId]);

    AuditLog::record([
        'action'         => 'admin.kyc_submit',
        'actor_admin_id' => $actor['id'],
        'target_user_id' => $userId,
        'after'          => ['count' => count($uploaded), 'kyc_status' => 'Under Review'],
    ]);
    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    foreach ($movedFiles as $p) @unlink($p);
    throw $e;
}

AdminNotify::emitForUser(
    $userId,
    'kyc',
    "KYC documents uploaded for {$user['name']}",
    count($uploaded) . ' document(s) on file; awaiting review',
    'kyc',
    $userId
);

ciq_json(['uploaded' => $uploaded, 'kyc_status' => 'Under Review']);
