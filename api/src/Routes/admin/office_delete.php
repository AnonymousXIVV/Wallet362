<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/offices/{id}
 *
 * Deletes an office and cascade-deletes all its teams and staff.
 * All leads assigned to staff in this office are returned to the pool.
 *
 * Authorization: Super Admin only.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete offices', 403);
}

$officeId = trim((string)($_GET['office_id'] ?? ''));
if ($officeId === '') {
    ciq_error('bad_request', 'office id is required', 400);
}

$pdo = Db::pdo();

$stmt = $pdo->prepare('SELECT id, name FROM offices WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $officeId]);
$office = $stmt->fetch();
if (!$office) {
    ciq_error('not_found', 'office not found', 404);
}

$pdo->beginTransaction();
try {
    // Get all staff in this office for cascade.
    $staffStmt = $pdo->prepare('SELECT id FROM admins WHERE office_id = :oid');
    $staffStmt->execute([':oid' => $officeId]);
    $staffIds = array_column($staffStmt->fetchAll(), 'id');

    $totalLeadsUnassigned = 0;
    foreach ($staffIds as $sid) {
        $u = $pdo->prepare('UPDATE users SET agent_id = NULL WHERE agent_id = :sid');
        $u->execute([':sid' => $sid]);
        $totalLeadsUnassigned += $u->rowCount();
    }

    // Hard-delete all staff in the office.
    $pdo->prepare('DELETE FROM admins WHERE office_id = :oid')
        ->execute([':oid' => $officeId]);

    // Hard-delete all teams in the office.
    $pdo->prepare('DELETE FROM teams WHERE office_id = :oid')
        ->execute([':oid' => $officeId]);

    // Hard-delete the office.
    $pdo->prepare('DELETE FROM offices WHERE id = :id')
        ->execute([':id' => $officeId]);

    AuditLog::record([
        'action'         => 'admin.office_delete',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => [
            'id'               => $officeId,
            'name'             => $office['name'],
            'staff_deleted'    => count($staffIds),
            'leads_unassigned' => $totalLeadsUnassigned,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'deleted'          => true,
    'office_id'        => $officeId,
    'staff_deleted'    => count($staffIds),
    'leads_unassigned' => $totalLeadsUnassigned,
]);
