<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/signup-requests/{id}
 *
 * Permanently removes a signup request row (SA only).
 * Used by the admin panel to clean up old / spam entries.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$requestId = (string)($_GET['signup_request_id'] ?? '');
if ($requestId === '') ciq_error('bad_request', 'signup_request_id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete signup requests', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM signup_requests WHERE id = :id LIMIT 1');
$st->execute([':id' => $requestId]);
$row = $st->fetch();
if (!$row) ciq_error('not_found', 'signup request not found', 404);

$pdo->prepare('DELETE FROM signup_requests WHERE id = :id')->execute([':id' => $requestId]);

AuditLog::record([
    'action'         => 'admin.signup_request_delete',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'before'         => [
        'id'    => $requestId,
        'email' => $row['email'] ?? '',
    ],
]);

ciq_json(['ok' => true, 'id' => $requestId]);
