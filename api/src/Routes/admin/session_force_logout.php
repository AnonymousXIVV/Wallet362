<?php
declare(strict_types=1);

/**
 * POST /api/admin/sessions/{id}/force-logout
 * Super Admin only.
 *
 * For clients : bumps token_version (kills all their JWTs) + marks all their sessions logged-out.
 * For admins  : bumps admin token_version + marks all their sessions logged-out.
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

$sessId = (int)($m[1] ?? 0);
if ($sessId <= 0) ciq_error('not_found', 'Session not found.', 404);

$pdo = Db::pdo();
$now = time();

$row = $pdo->prepare("SELECT user_type, user_id, admin_id FROM sessions WHERE id=:id LIMIT 1");
$row->execute([':id' => $sessId]);
$sess = $row->fetch();
if (!$sess) ciq_error('not_found', 'Session not found.', 404);

$userType = $sess['user_type'];
$ownerId  = $userType === 'admin' ? $sess['admin_id'] : $sess['user_id'];

// Mark ALL sessions for this owner as logged out.
$col = $userType === 'admin' ? 'admin_id' : 'user_id';
$pdo->prepare("UPDATE sessions SET logged_out_at=:t WHERE $col=:oid AND logged_out_at IS NULL")
    ->execute([':t' => $now, ':oid' => $ownerId]);

// Bump token_version to invalidate all existing JWTs.
if ($userType === 'client') {
    $pdo->prepare("UPDATE users SET token_version = token_version + 1 WHERE id=:id")
        ->execute([':id' => $ownerId]);
} else {
    try {
        $pdo->prepare("UPDATE admins SET token_version = token_version + 1 WHERE id=:id")
            ->execute([':id' => $ownerId]);
    } catch (\Throwable) {
        // token_version column may not exist yet on old DBs — gracefully skip.
    }
}

ciq_json(['ok' => true]);
