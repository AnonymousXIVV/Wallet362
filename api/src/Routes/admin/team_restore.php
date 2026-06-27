<?php
declare(strict_types=1);

/**
 * POST /api/admin/teams/{id}/restore
 *
 * Clears deleted_at on a soft-deleted team.
 * Authorization: Super Admin only.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may restore teams', 403);
}

$teamId = trim((string)($_GET['team_id'] ?? ''));
if ($teamId === '') {
    ciq_error('bad_request', 'team id is required', 400);
}

$pdo = Db::pdo();
$stmt = $pdo->prepare('SELECT id, name, office_id, deleted_at FROM teams WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $teamId]);
$team = $stmt->fetch();
if (!$team) {
    ciq_error('not_found', 'team not found', 404);
}
if ($team['deleted_at'] === null) {
    ciq_error('conflict', 'team is not in the recycle bin', 409);
}

$office = $pdo->prepare('SELECT deleted_at FROM offices WHERE id = :id LIMIT 1');
$office->execute([':id' => $team['office_id']]);
$officeRow = $office->fetch();
if ($officeRow && $officeRow['deleted_at'] !== null) {
    ciq_error('conflict', 'parent office is deleted; restore the office first', 409);
}

$pdo->prepare('UPDATE teams SET deleted_at = NULL WHERE id = :id')
    ->execute([':id' => $teamId]);

AuditLog::record([
    'action'         => 'admin.team_restore',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'after'          => ['id' => $teamId, 'name' => $team['name']],
]);

ciq_json(['ok' => true, 'team_id' => $teamId]);
