<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/users/{id}
 *
 * Soft-delete: stamps users.deleted_at + deleted_by. AuthGuard treats
 * deleted users as if the row didn't exist, and the login routes do the
 * same — so the customer is locked out the next time they hit the API.
 *
 * Authorization: Super Admin only (matches user_block sensitivity but
 * tighter — soft-delete also frees up the email for restore decisions).
 *
 * 200: { ok: true, deleted_at }
 * 404: user not found / already deleted
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete users', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$pdo = Db::pdo();
$cur = $pdo->prepare('SELECT id, name, email, deleted_at FROM users WHERE id = :id LIMIT 1');
$cur->execute([':id' => $userId]);
$user = $cur->fetch();
if (!$user || $user['deleted_at'] !== null) {
    ciq_error('not_found', 'user not found', 404);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE users
            SET deleted_at    = :now,
                deleted_by    = :who,
                token_version = token_version + 1,
                updated_at    = :now
          WHERE id = :id'
    )->execute([':now' => $now, ':who' => $actor['id'], ':id' => $userId]);

    AuditLog::record([
        'action'         => 'admin.user_delete',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'before'         => ['email' => $user['email']],
        'after'          => ['deleted_at' => $now],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true, 'deleted_at' => $now]);
