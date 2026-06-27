<?php
declare(strict_types=1);

/**
 * POST /api/admin/staff/{id}/unblock
 *
 * Restores a previously Suspended staff account to Active. Cannot revive
 * Disabled accounts (those are intentionally permanent — see staff_delete.php).
 *
 * Authorization: same as staff_block.
 *
 * URL segment: {id} → $_GET['staff_id']
 *
 * 200: { staff: { id, name, role, status } }
 * 409: not currently Suspended
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor        = AuthGuard::requireAdmin();
$role         = $actor['role'];
$callerId     = $actor['id'];
$callerOffice = $actor['office_id'] ?? null;
$callerTeam   = $actor['team_id']   ?? null;

$staffId = trim((string)($_GET['staff_id'] ?? ''));
if ($staffId === '') {
    ciq_error('bad_request', 'staff id is required', 400);
}

$pdo = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT id, name, role, office_id, team_id, status FROM admins WHERE id = :id LIMIT 1'
);
$stmt->execute([':id' => $staffId]);
$target = $stmt->fetch();
if (!$target) {
    ciq_error('not_found', 'staff not found', 404);
}

if ($target['role'] === 'Super Admin') {
    ciq_error('forbidden', 'cannot modify a Super Admin via this endpoint', 403);
}

switch ($role) {
    case 'Super Admin':
        break;

    case 'Office Manager':
        if ($target['role'] === 'Office Manager' || $target['office_id'] !== $callerOffice) {
            ciq_error('forbidden', 'staff is not in your scope', 403);
        }
        break;

    case 'Team Leader':
        if ($target['role'] !== 'Agent' || $target['team_id'] !== $callerTeam) {
            ciq_error('forbidden', 'team leaders may only unblock agents in their own team', 403);
        }
        break;

    default:
        ciq_error('forbidden', 'this role may not unblock staff', 403);
}

if ($target['status'] !== 'Suspended') {
    ciq_error(
        'conflict',
        sprintf('staff is %s — only Suspended accounts can be unblocked', $target['status']),
        409
    );
}

$pdo->beginTransaction();
try {
    $pdo->prepare("UPDATE admins SET status = 'Active' WHERE id = :id")
        ->execute([':id' => $staffId]);

    AuditLog::record([
        'action'          => 'admin.staff_unblock',
        'actor_admin_id'  => $callerId,
        'actor_role'      => $role,
        'target_admin_id' => $staffId,
        'before'          => ['status' => 'Suspended'],
        'after'           => ['status' => 'Active'],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'staff' => [
        'id'     => $staffId,
        'name'   => $target['name'],
        'role'   => $target['role'],
        'status' => 'Active',
    ],
]);
