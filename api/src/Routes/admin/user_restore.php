<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/restore
 *
 * Reverses a soft-delete. Refuses if the email has since been claimed by
 * a different live user (409 — admin must rename one of them first).
 *
 * Authorization: Super Admin only.
 *
 * 200: { ok: true }
 * 404: user not found / not deleted
 * 409: email collision with a live user
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may restore users', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$pdo = Db::pdo();
$cur = $pdo->prepare('SELECT id, email, deleted_at FROM users WHERE id = :id LIMIT 1');
$cur->execute([':id' => $userId]);
$user = $cur->fetch();
if (!$user || $user['deleted_at'] === null) {
    ciq_error('not_found', 'user not found or not deleted', 404);
}

$dupe = $pdo->prepare(
    'SELECT id FROM users
      WHERE email = :e COLLATE NOCASE AND deleted_at IS NULL AND id != :id LIMIT 1'
);
$dupe->execute([':e' => $user['email'], ':id' => $userId]);
if ($dupe->fetchColumn() !== false) {
    ciq_error('email_taken', 'a live user now owns this email; rename it first', 409);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->prepare(
    'UPDATE users
        SET deleted_at = NULL,
            deleted_by = NULL,
            updated_at = :now
      WHERE id = :id'
)->execute([':now' => $now, ':id' => $userId]);

AuditLog::record([
    'action'         => 'admin.user_restore',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
]);

ciq_json(['ok' => true]);
