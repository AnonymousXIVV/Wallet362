<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/teams/{id}
 *
 * Deletes a team and cascade-deletes all staff in that team.
 * Their assigned leads are returned to the unassigned pool.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$role  = $actor['role'];
$callerOffice = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may delete teams', 403);
}
if ($role === 'Office Manager' && $callerOffice === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

$teamId = trim((string)($_GET['team_id'] ?? ''));
if ($teamId === '') {
    ciq_error('bad_request', 'team id is required', 400);
}

$pdo = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT id, office_id, name, deleted_at FROM teams WHERE id = :id LIMIT 1'
);
$stmt->execute([':id' => $teamId]);
$team = $stmt->fetch();
if (!$team) {
    ciq_error('not_found', 'team not found', 404);
}

if ($role === 'Office Manager' && $team['office_id'] !== $callerOffice) {
    ciq_error('forbidden', 'cannot delete teams in another office', 403);
}

$pdo->beginTransaction();
try {
    // Get all staff in this team for cascade.
    $staffStmt = $pdo->prepare('SELECT id FROM admins WHERE team_id = :tid');
    $staffStmt->execute([':tid' => $teamId]);
    $staffIds = array_column($staffStmt->fetchAll(), 'id');

    $totalLeadsUnassigned = 0;
    foreach ($staffIds as $sid) {
        $u = $pdo->prepare('UPDATE users SET agent_id = NULL WHERE agent_id = :sid');
        $u->execute([':sid' => $sid]);
        $totalLeadsUnassigned += $u->rowCount();
    }

    // Hard-delete all staff in the team.
    $pdo->prepare('DELETE FROM admins WHERE team_id = :tid')
        ->execute([':tid' => $teamId]);

    // Hard-delete the team itself.
    $pdo->prepare('DELETE FROM teams WHERE id = :id')
        ->execute([':id' => $teamId]);

    AuditLog::record([
        'action'         => 'admin.team_delete',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'before'         => [
            'id'               => $teamId,
            'name'             => $team['name'],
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
    'team_id'          => $teamId,
    'staff_deleted'    => count($staffIds),
    'leads_unassigned' => $totalLeadsUnassigned,
]);
