<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/staff/{id}
 *
 * Hard-deletes a staff account and unassigns all their leads back to the pool.
 * Authorization: Super Admin only.
 *
 * 200: { deleted: true, staff_id: "...", leads_unassigned: <int> }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete staff accounts', 403);
}

$staffId = trim((string)($_GET['staff_id'] ?? ''));
if ($staffId === '') {
    ciq_error('bad_request', 'staff id is required', 400);
}
if ($staffId === $actor['id']) {
    ciq_error('forbidden', 'cannot delete your own account', 403);
}

$pdo = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT id, name, role, status FROM admins WHERE id = :id LIMIT 1'
);
$stmt->execute([':id' => $staffId]);
$target = $stmt->fetch();
if (!$target) {
    ciq_error('not_found', 'staff not found', 404);
}

if ($target['role'] === 'Super Admin') {
    ciq_error('forbidden', 'cannot delete a Super Admin', 403);
}

$pdo->beginTransaction();
try {
    // Unassign all leads that were assigned to this staff member.
    $unassignStmt = $pdo->prepare(
        'UPDATE users SET agent_id = NULL WHERE agent_id = :id'
    );
    $unassignStmt->execute([':id' => $staffId]);
    $leadsUnassigned = $unassignStmt->rowCount();

    // Hard-delete the staff record.
    $pdo->prepare('DELETE FROM admins WHERE id = :id')
        ->execute([':id' => $staffId]);

    AuditLog::record([
        'action'          => 'admin.staff_delete',
        'actor_admin_id'  => $actor['id'],
        'actor_role'      => $actor['role'],
        'before'          => [
            'id'              => $staffId,
            'name'            => $target['name'],
            'role'            => $target['role'],
            'status'          => $target['status'],
            'leads_unassigned'=> $leadsUnassigned,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'deleted'          => true,
    'staff_id'         => $staffId,
    'leads_unassigned' => $leadsUnassigned,
]);
