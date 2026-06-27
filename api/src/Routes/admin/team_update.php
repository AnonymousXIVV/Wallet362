<?php
declare(strict_types=1);

/**
 * PATCH /api/admin/teams/{id}
 *
 * Mutable fields: name, max_size.
 *
 * Authorization:
 *   Super Admin   — any team
 *   Office Mgr    — only teams in own office
 *   Team Leader   — 403
 *   Agent         — 403
 *
 * URL segment: {id} → $_GET['team_id']
 *
 * Request body (JSON, at least one field required):
 *   name      string  1..80, unique within the team's office (case-insensitive)
 *   max_size  int     1..200
 *
 * 200: { team: { id, name, office_id, max_size, created_at } }
 * 409 if shrinking max_size below the current agent count.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$role  = $actor['role'];
$callerOffice = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may update teams', 403);
}
if ($role === 'Office Manager' && $callerOffice === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

$teamId = trim((string)($_GET['team_id'] ?? ''));
if ($teamId === '') {
    ciq_error('bad_request', 'team id is required', 400);
}

$body = ciq_json_body();

$nameProvided    = array_key_exists('name', $body);
$maxSizeProvided = array_key_exists('max_size', $body);

if (!$nameProvided && !$maxSizeProvided) {
    ciq_error('bad_request', 'provide at least one of: name, max_size', 400);
}

$name = null;
if ($nameProvided) {
    $name = trim((string)$body['name']);
    if ($name === '') {
        ciq_error('bad_request', 'name cannot be empty', 400);
    }
    if (mb_strlen($name) > 80) {
        ciq_error('bad_request', 'name must be 80 chars or fewer', 400);
    }
}

$maxSize = null;
if ($maxSizeProvided) {
    if (!is_int($body['max_size'])) {
        ciq_error('bad_request', 'max_size must be an integer', 400);
    }
    $maxSize = (int)$body['max_size'];
    if ($maxSize < 1 || $maxSize > 200) {
        ciq_error('bad_request', 'max_size must be between 1 and 200', 400);
    }
}

$pdo = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT id, office_id, name, max_size, created_at FROM teams WHERE id = :id LIMIT 1'
);
$stmt->execute([':id' => $teamId]);
$team = $stmt->fetch();
if (!$team) {
    ciq_error('not_found', 'team not found', 404);
}

if ($role === 'Office Manager' && $team['office_id'] !== $callerOffice) {
    ciq_error('forbidden', 'cannot update teams in another office', 403);
}

if ($name !== null && strcasecmp($name, (string)$team['name']) !== 0) {
    $dup = $pdo->prepare(
        'SELECT 1 FROM teams
          WHERE office_id = :oid AND name = :n COLLATE NOCASE AND id <> :id LIMIT 1'
    );
    $dup->execute([':oid' => $team['office_id'], ':n' => $name, ':id' => $teamId]);
    if ($dup->fetch()) {
        ciq_error('conflict', 'a team with that name already exists in this office', 409);
    }
}

if ($maxSize !== null && $maxSize < (int)$team['max_size']) {
    // Don't let the cap drop below the live agent count.
    $countStmt = $pdo->prepare(
        "SELECT COUNT(*) FROM admins WHERE team_id = :tid AND role = 'Agent'"
    );
    $countStmt->execute([':tid' => $teamId]);
    $live = (int)$countStmt->fetchColumn();
    if ($maxSize < $live) {
        ciq_error(
            'conflict',
            sprintf(
                'cannot shrink max_size to %d — team currently has %d agent(s)',
                $maxSize,
                $live
            ),
            409
        );
    }
}

$before = ['name' => $team['name'], 'max_size' => (int)$team['max_size']];
$after  = $before;

$pdo->beginTransaction();
try {
    if ($name !== null) {
        $pdo->prepare('UPDATE teams SET name = :n WHERE id = :id')
            ->execute([':n' => $name, ':id' => $teamId]);
        $after['name'] = $name;
    }
    if ($maxSize !== null) {
        $pdo->prepare('UPDATE teams SET max_size = :ms WHERE id = :id')
            ->execute([':ms' => $maxSize, ':id' => $teamId]);
        $after['max_size'] = $maxSize;
    }

    AuditLog::record([
        'action'         => 'admin.team_update',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'before'         => $before,
        'after'          => $after,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'team' => [
        'id'         => $teamId,
        'name'       => $after['name'],
        'office_id'  => $team['office_id'],
        'max_size'   => $after['max_size'],
        'created_at' => $team['created_at'],
    ],
]);
