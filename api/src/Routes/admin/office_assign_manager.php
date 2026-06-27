<?php
declare(strict_types=1);

/**
 * POST /api/admin/offices/{id}/manager
 *
 * Assigns an existing Office Manager admin record to an office. Used by the
 * SuperAdminPanel "Assign manager..." dropdown when a free-floating OM exists.
 *
 * Authorization: Super Admin only.
 *
 * URL segment: {id} → $_GET['office_id']
 *
 * Request body (JSON):
 *   admin_id  string  required  The Office Manager admin to attach.
 *
 * 200: { office_id, manager: { id, name, email, role, office_id, status } }
 * 400: missing fields
 * 403: caller is not Super Admin
 * 404: office or admin not found
 * 409: target admin is not an Office Manager, or office already has a manager
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may assign office managers', 403);
}

$officeId = trim((string)($_GET['office_id'] ?? ''));
if ($officeId === '') {
    ciq_error('bad_request', 'office id is required', 400);
}

$body    = ciq_json_body();
$adminId = trim((string)($body['admin_id'] ?? ''));
if ($adminId === '') {
    ciq_error('bad_request', 'admin_id is required', 400);
}

$pdo = Db::pdo();

$officeStmt = $pdo->prepare('SELECT id, name FROM offices WHERE id = :id LIMIT 1');
$officeStmt->execute([':id' => $officeId]);
$office = $officeStmt->fetch();
if (!$office) {
    ciq_error('not_found', 'office not found', 404);
}

$adminStmt = $pdo->prepare(
    'SELECT id, name, email, role, office_id, status FROM admins WHERE id = :id LIMIT 1'
);
$adminStmt->execute([':id' => $adminId]);
$admin = $adminStmt->fetch();
if (!$admin) {
    ciq_error('not_found', 'admin not found', 404);
}
if ($admin['role'] !== 'Office Manager') {
    ciq_error('conflict', 'target admin is not an Office Manager', 409);
}

// Refuse if the office already has a manager (use a separate "reassign" flow
// for moving managers around — keeps the audit trail clean).
$existing = $pdo->prepare(
    "SELECT id FROM admins
      WHERE office_id = :oid AND role = 'Office Manager' AND id <> :aid LIMIT 1"
);
$existing->execute([':oid' => $officeId, ':aid' => $adminId]);
if ($existing->fetch()) {
    ciq_error('conflict', 'this office already has an Office Manager', 409);
}

$beforeOfficeId = $admin['office_id'];

$pdo->beginTransaction();
try {
    $pdo->prepare('UPDATE admins SET office_id = :oid, team_id = NULL WHERE id = :aid')
        ->execute([':oid' => $officeId, ':aid' => $adminId]);

    AuditLog::record([
        'action'          => 'admin.office_assign_manager',
        'actor_admin_id'  => $actor['id'],
        'actor_role'      => $actor['role'],
        'target_admin_id' => $adminId,
        'before'          => ['office_id' => $beforeOfficeId],
        'after'           => ['office_id' => $officeId],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'office_id' => $officeId,
    'manager'   => [
        'id'        => $admin['id'],
        'name'      => $admin['name'],
        'email'     => $admin['email'],
        'role'      => 'Office Manager',
        'office_id' => $officeId,
        'team_id'   => null,
        'status'    => $admin['status'],
    ],
]);
