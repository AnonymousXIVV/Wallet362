<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/deposit-requests/{id}
 *
 * Permanently removes a deposit request (SA only).
 * Should only be used on Rejected/Cancelled requests to clean up history.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$requestId = (string)($_GET['deposit_request_id'] ?? '');
if ($requestId === '') ciq_error('bad_request', 'deposit_request_id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete deposit requests', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM deposit_requests WHERE id = :id LIMIT 1');
$st->execute([':id' => $requestId]);
$row = $st->fetch();
if (!$row) ciq_error('not_found', 'deposit request not found', 404);

$pdo->prepare('DELETE FROM deposit_requests WHERE id = :id')->execute([':id' => $requestId]);

AuditLog::record([
    'action'         => 'admin.deposit_request_delete',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'before'         => [
        'id'     => $requestId,
        'status' => $row['status'] ?? '',
        'asset'  => $row['asset']  ?? '',
    ],
]);

ciq_json(['ok' => true, 'id' => $requestId]);
