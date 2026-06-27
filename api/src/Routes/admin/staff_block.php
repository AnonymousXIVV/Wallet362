<?php
declare(strict_types=1);

/**
 * POST /api/admin/staff/{id}/block
 *
 * Suspends a staff account (status = 'Suspended'). Because AuthGuard re-fetches
 * the row on every request, the lockout takes effect on the very next API call.
 *
 * Authorization:
 *   Super Admin   — any staff except other Super Admins
 *   Office Mgr    — TLs and Agents in own office; never another OM
 *   Team Leader   — Agents in own team only
 *   Agent         — 403
 *
 * URL segment: {id} → $_GET['staff_id']
 *
 * Request body (JSON, optional):
 *   reason  string  free-form, stored in audit only
 *
 * 200: { staff: { id, name, role, status } }
 * 409 if already Suspended.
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

if ($staffId === $callerId) {
    ciq_error('forbidden', 'cannot block your own account', 403);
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

// --- Authorization rules ---------------------------------------------------
if ($target['role'] === 'Super Admin') {
    ciq_error('forbidden', 'cannot block a Super Admin', 403);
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
            ciq_error('forbidden', 'team leaders may only block agents in their own team', 403);
        }
        break;

    default:
        ciq_error('forbidden', 'this role may not block staff', 403);
}

if ($target['status'] === 'Suspended') {
    ciq_error('already_blocked', 'staff is already Suspended', 409);
}

$body   = ciq_json_body();
$reason = isset($body['reason']) ? trim((string)$body['reason']) : null;
if ($reason === '') {
    $reason = null;
}

$pdo->beginTransaction();
try {
    $pdo->prepare("UPDATE admins SET status = 'Suspended' WHERE id = :id")
        ->execute([':id' => $staffId]);

    AuditLog::record([
        'action'          => 'admin.staff_block',
        'actor_admin_id'  => $callerId,
        'actor_role'      => $role,
        'target_admin_id' => $staffId,
        'before'          => ['status' => $target['status']],
        'after'           => array_filter([
            'status' => 'Suspended',
            'reason' => $reason,
        ]),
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
        'status' => 'Suspended',
    ],
]);
