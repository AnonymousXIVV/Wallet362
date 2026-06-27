<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/users/{id}/transactions
 *
 * Wipes the entire transaction ledger for a single client.
 * This is a destructive, irreversible action — Super Admin only.
 *
 * URL segment: {id} captured by the front controller into $_GET['user_id'].
 *
 * 200: { deleted: <count>, user_id: "..." }
 * 403: role not allowed
 * 404: user not found
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor   = AuthGuard::requireAdmin();
$actorId = $actor['id'];
$role    = $actor['role'];

if ($role !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may clear transaction history', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$pdo = Db::pdo();

$userStmt = $pdo->prepare('SELECT id, name FROM users WHERE id = :id LIMIT 1');
$userStmt->execute([':id' => $userId]);
$user = $userStmt->fetch();
if (!$user) ciq_error('not_found', 'user not found', 404);

$countStmt = $pdo->prepare('SELECT COUNT(*) FROM transactions WHERE user_id = :uid');
$countStmt->execute([':uid' => $userId]);
$total = (int)$countStmt->fetchColumn();

$pdo->beginTransaction();
try {
    $pdo->prepare('DELETE FROM transactions WHERE user_id = :uid')
        ->execute([':uid' => $userId]);

    AuditLog::record([
        'action'          => 'admin.transactions_clear',
        'actor_admin_id'  => $actorId,
        'actor_role'      => $role,
        'target_user_id'  => $userId,
        'before'          => ['total_deleted' => $total, 'user_name' => $user['name']],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['deleted' => $total, 'user_id' => $userId]);
