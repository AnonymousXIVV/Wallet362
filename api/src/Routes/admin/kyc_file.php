<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/kyc/{docId}/file
 *
 * Streams a single KYC document file to the authenticated admin. Records an
 * audit entry of action='admin.kyc_view' so every document access is logged.
 *
 * Authorization: Super Admin and Office Manager only — Team Leader / Agent
 * can SEE the kyc_documents list (so they know what's been uploaded) but
 * cannot pull the bytes (PII discipline; ARCHITECTURE.md §7 limits docs view
 * to the reviewer roles).
 *
 * 200: binary stream with Content-Type matching the file
 * 403: caller role insufficient or user outside silo
 * 404: user / doc not found
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may view KYC documents', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
$docId  = trim((string)($_GET['doc_id']  ?? ''));
if ($userId === '' || $docId === '') {
    ciq_error('bad_request', 'user id and doc id are required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo = Db::pdo();
$doc = $pdo->prepare(
    'SELECT id, user_id, kind, storage_path
       FROM kyc_documents
      WHERE id = :id AND user_id = :uid
      LIMIT 1'
);
$doc->execute([':id' => $docId, ':uid' => $userId]);
$row = $doc->fetch();
if (!$row) {
    ciq_error('not_found', 'document not found', 404);
}

$abs = CIQ_STORAGE . '/' . $row['storage_path'];
$real = realpath($abs);
$base = realpath(CIQ_STORAGE);
// Defence in depth: never serve a path that escapes the storage root.
if ($real === false || $base === false || !str_starts_with($real, $base . DIRECTORY_SEPARATOR)) {
    ciq_error('not_found', 'document missing on disk', 404);
}
if (!is_readable($real)) {
    ciq_error('not_found', 'document missing on disk', 404);
}

$finfo = new finfo(FILEINFO_MIME_TYPE);
$mime  = $finfo->file($real) ?: 'application/octet-stream';
$ext   = pathinfo($real, PATHINFO_EXTENSION);
$dlName = sprintf('%s_%s_%s.%s', $row['kind'], $userId, $row['id'], $ext);

// Log the access (read tx is fine; not bundled with a write).
AuditLog::record([
    'action'         => 'admin.kyc_view',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'after'          => ['doc_id' => $row['id'], 'kind' => $row['kind']],
]);

// Stream the file directly. Content-Disposition is `inline` so the admin's
// browser previews PDFs/images in-tab; switch to attachment if you want it
// to download instead.
header('Content-Type: ' . $mime);
header('Content-Length: ' . filesize($real));
header('Content-Disposition: inline; filename="' . $dlName . '"');
header('Cache-Control: private, no-store, max-age=0');
readfile($real);
exit;
