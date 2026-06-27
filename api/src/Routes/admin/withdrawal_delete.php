<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/withdrawals/{id}
 *
 * Permanently removes a withdrawal record (SA only).
 * Intended for cleaning up rejected/cancelled history entries.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$withdrawalId = (string)($_GET['withdrawal_id'] ?? '');
if ($withdrawalId === '') ciq_error('bad_request', 'withdrawal_id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete withdrawal records', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM withdrawals WHERE id = :id LIMIT 1');
$st->execute([':id' => $withdrawalId]);
$row = $st->fetch();
if (!$row) ciq_error('not_found', 'withdrawal not found', 404);

$pdo->prepare('DELETE FROM withdrawals WHERE id = :id')->execute([':id' => $withdrawalId]);

AuditLog::record([
    'action'         => 'admin.withdrawal_delete',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'before'         => [
        'id'     => $withdrawalId,
        'status' => $row['status'] ?? '',
        'asset'  => $row['asset']  ?? '',
    ],
]);

ciq_json(['ok' => true, 'id' => $withdrawalId]);
