<?php
declare(strict_types=1);

/**
 * POST /api/client/profile/avatar
 *
 * Accepts a single multipart file field named `avatar`.
 * Stores the image in storage/uploads/avatars/{user_id}.{ext},
 * records the URL in users.avatar_url, writes an audit log entry.
 *
 * Accepted MIME types: image/jpeg, image/png, image/webp, image/gif
 * Max size: 5 MB
 *
 * 200: { avatar_url: "/api/client/profile/avatar/{user_id}" }
 * 400: missing file, wrong type, too large
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();

$allowedMime = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'];
$maxBytes    = 5 * 1024 * 1024; // 5 MB

if (!isset($_FILES['avatar']) || $_FILES['avatar']['error'] !== UPLOAD_ERR_OK) {
    $code = $_FILES['avatar']['error'] ?? -1;
    if ($code === UPLOAD_ERR_INI_SIZE || $code === UPLOAD_ERR_FORM_SIZE) {
        ciq_error('file_too_large', 'File exceeds the maximum allowed size of 5 MB.', 400);
    }
    ciq_error('missing_file', 'No avatar file received. Please select an image.', 400);
}

$tmp      = $_FILES['avatar']['tmp_name'];
$origName = $_FILES['avatar']['name'] ?? '';
$size     = (int)$_FILES['avatar']['size'];

if ($size > $maxBytes) {
    ciq_error('file_too_large', 'File exceeds the maximum allowed size of 5 MB.', 400);
}

// Verify MIME by reading the actual bytes (not just the browser-provided type).
$finfo    = new finfo(FILEINFO_MIME_TYPE);
$mimeType = $finfo->file($tmp);

if (!in_array($mimeType, $allowedMime, true)) {
    ciq_error('invalid_file_type', 'Only JPEG, PNG, WebP, and GIF images are accepted.', 400);
}

$extMap = [
    'image/jpeg' => 'jpg',
    'image/png'  => 'png',
    'image/webp' => 'webp',
    'image/gif'  => 'gif',
];
$ext = $extMap[$mimeType];

$dir = CIQ_STORAGE . '/uploads/avatars';
if (!is_dir($dir)) {
    @mkdir($dir, 0775, true);
}

$fileName  = $user['id'] . '.' . $ext;
$destPath  = $dir . '/' . $fileName;

// Remove any existing avatar files for this user (all extensions).
foreach (['jpg', 'png', 'webp', 'gif'] as $oldExt) {
    $old = $dir . '/' . $user['id'] . '.' . $oldExt;
    if (is_file($old)) @unlink($old);
}

if (!move_uploaded_file($tmp, $destPath)) {
    ciq_error('upload_failed', 'Could not save the uploaded file. Please try again.', 500);
}

$avatarUrl = '/api/client/profile/avatar/' . $user['id'];
$now       = gmdate('Y-m-d\TH:i:s\Z');

$pdo = Db::pdo();
$pdo->prepare('UPDATE users SET avatar_url = :url, updated_at = :now WHERE id = :id')
    ->execute([':url' => $avatarUrl, ':now' => $now, ':id' => $user['id']]);

AuditLog::record([
    'action'         => 'client.avatar_upload',
    'target_user_id' => $user['id'],
    'after'          => ['avatar_url' => $avatarUrl],
]);

ciq_json(['avatar_url' => $avatarUrl]);
