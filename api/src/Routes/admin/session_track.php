<?php
declare(strict_types=1);

/**
 * POST /api/admin/sessions/track
 *
 * Super-admin only. Marks a user/staff member as "tracked" —
 * the SA will receive a notification each time they come online.
 *
 * Body: { user_type: 'admin'|'client', user_id: <int> }
 */

use CIQ\Db;
use CIQ\Jwt;

$raw   = trim((string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
$token = str_starts_with($raw, 'Bearer ') ? substr($raw, 7) : $raw;
if ($token === '') $token = $_COOKIE['ciq_admin_jwt'] ?? '';
try {
    $caller = Jwt::verify($token, Jwt::AUD_ADMIN);
} catch (\Throwable) {
    ciq_error('unauthorized', 'Not signed in.', 401);
}
if (($caller['role'] ?? '') !== 'Super Admin') {
    ciq_error('forbidden', 'Super admin only.', 403);
}

$body     = ciq_json_body();
$userType = (string)($body['user_type'] ?? '');
$userId   = (int)($body['user_id'] ?? 0);

if (!in_array($userType, ['admin', 'client'], true) || $userId <= 0) {
    ciq_error('bad_request', 'user_type and user_id are required', 400);
}

$pdo = Db::pdo();

try {
    $pdo->prepare(
        "INSERT OR IGNORE INTO tracked_sessions
            (tracked_by_admin_id, user_type, tracked_user_id, created_at)
         VALUES (:me, :ut, :uid, :ts)"
    )->execute([
        ':me'  => $caller['sub'],
        ':ut'  => $userType,
        ':uid' => $userId,
        ':ts'  => time(),
    ]);
} catch (\Throwable $e) {
    ciq_error('server_error', 'Could not track user: ' . $e->getMessage(), 500);
}

ciq_json(['ok' => true]);
