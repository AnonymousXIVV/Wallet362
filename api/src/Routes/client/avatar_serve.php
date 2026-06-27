<?php
declare(strict_types=1);

/**
 * GET /api/client/profile/avatar/{user_id}
 *
 * Serves the stored profile picture for the given user.
 * Public (no auth required) so the admin panel can also display avatars.
 *
 * 200: image bytes
 * 404: no avatar on file
 */

$userId = (string)($_GET['user_id'] ?? '');
if ($userId === '' || !preg_match('/^[A-Za-z0-9]+$/', $userId)) {
    http_response_code(404);
    exit;
}

$dir = CIQ_STORAGE . '/uploads/avatars';

$found = null;
foreach (['jpg', 'png', 'webp', 'gif'] as $ext) {
    $path = $dir . '/' . $userId . '.' . $ext;
    if (is_file($path)) {
        $found = ['path' => $path, 'ext' => $ext];
        break;
    }
}

if (!$found) {
    http_response_code(404);
    exit;
}

$mimeMap = [
    'jpg'  => 'image/jpeg',
    'png'  => 'image/png',
    'webp' => 'image/webp',
    'gif'  => 'image/gif',
];

$mime = $mimeMap[$found['ext']] ?? 'image/jpeg';

header('Content-Type: ' . $mime);
header('Cache-Control: public, max-age=86400');
header('Content-Length: ' . filesize($found['path']));
readfile($found['path']);
exit;
