<?php
declare(strict_types=1);

/**
 * POST /api/admin/staff
 *
 * Creates a new admin (staff) account. Currently supports creating Agents
 * pinned to a specific team. Office Manager and Team Leader accounts are
 * created via /api/admin/offices and /api/admin/teams respectively.
 *
 * Authorization:
 *   Super Admin   — any team in any office
 *   Office Mgr    — agents in own office only
 *   Team Leader   — agents in own team only
 *   Agent         — 403
 *
 * Request body (JSON):
 *   role       string  required  must be 'Agent' for now
 *   team_id    string  required  target team
 *   name       string  required  1..80 chars
 *   email      string  optional  defaults to slug@chainiq.local
 *   password   string  required  plain text — bcrypt-hashed before insert
 *
 * 201: { staff: { id, name, email, role, office_id, team_id, status, created_at } }
 * 409: team is at max_size, or duplicate email
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$actor        = AuthGuard::requireAdmin();
$role         = $actor['role'];
$callerOffice = $actor['office_id'] ?? null;
$callerTeam   = $actor['team_id']   ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager', 'Team Leader'], true)) {
    ciq_error('forbidden', 'this role may not create staff', 403);
}

$body = ciq_json_body();

$newRole  = trim((string)($body['role']     ?? 'Agent'));
$teamId   = trim((string)($body['team_id']  ?? ''));
$name     = trim((string)($body['name']     ?? ''));
$email    = trim((string)($body['email']    ?? ''));
$password = (string)($body['password'] ?? '');

if ($newRole !== 'Agent') {
    ciq_error('bad_request', 'only Agent staff can be created via this endpoint', 400);
}
if ($teamId === '')  { ciq_error('bad_request', 'team_id is required', 400); }
if ($name === '')    { ciq_error('bad_request', 'name is required', 400); }
if ($password === ''){ ciq_error('bad_request', 'password is required', 400); }
if (mb_strlen($name) > 80) {
    ciq_error('bad_request', 'name must be 80 chars or fewer', 400);
}

if ($email === '') {
    $slug  = strtolower(preg_replace('/[^A-Za-z0-9]+/', '', $name) ?: 'agent');
    $email = $slug . '@chainiq.local';
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'email is not a valid email', 400);
}

$pdo = Db::pdo();

$teamStmt = $pdo->prepare(
    'SELECT id, office_id, name, max_size FROM teams WHERE id = :id LIMIT 1'
);
$teamStmt->execute([':id' => $teamId]);
$team = $teamStmt->fetch();
if (!$team) {
    ciq_error('not_found', 'team not found', 404);
}

// --- Silo check ------------------------------------------------------------
if ($role === 'Office Manager' && $team['office_id'] !== $callerOffice) {
    ciq_error('forbidden', 'cannot create agents in another office', 403);
}
if ($role === 'Team Leader' && $team['id'] !== $callerTeam) {
    ciq_error('forbidden', 'cannot create agents in another team', 403);
}

// --- Capacity check --------------------------------------------------------
$countStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM admins WHERE team_id = :tid AND role = 'Agent'"
);
$countStmt->execute([':tid' => $teamId]);
$live = (int)$countStmt->fetchColumn();
if ($live >= (int)$team['max_size']) {
    ciq_error(
        'conflict',
        sprintf('team is at capacity (%d / %d agents)', $live, (int)$team['max_size']),
        409
    );
}

// --- Email uniqueness ------------------------------------------------------
$emailDup = $pdo->prepare('SELECT 1 FROM admins WHERE email = :e COLLATE NOCASE LIMIT 1');
$emailDup->execute([':e' => $email]);
if ($emailDup->fetch()) {
    ciq_error('conflict', 'an admin with that email already exists', 409);
}

$now    = gmdate('Y-m-d\TH:i:s\Z');
$newId  = Ulid::generate();

$pdo->beginTransaction();
try {
    $pdo->prepare(
        "INSERT INTO admins
            (id, name, email, password_hash, plain_password, role, office_id, team_id, status, created_at)
         VALUES
            (:id, :n, :e, :ph, :pw, 'Agent', :oid, :tid, 'Active', :ts)"
    )->execute([
        ':id'  => $newId,
        ':n'   => $name,
        ':e'   => $email,
        ':ph'  => Password::hash($password),
        ':pw'  => $password,
        ':oid' => $team['office_id'],
        ':tid' => $teamId,
        ':ts'  => $now,
    ]);

    AuditLog::record([
        'action'          => 'admin.staff_create',
        'actor_admin_id'  => $actor['id'],
        'actor_role'      => $role,
        'target_admin_id' => $newId,
        'after'           => [
            'name'      => $name,
            'email'     => $email,
            'role'      => 'Agent',
            'office_id' => $team['office_id'],
            'team_id'   => $teamId,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'staff' => [
        'id'         => $newId,
        'name'       => $name,
        'email'      => $email,
        'role'       => 'Agent',
        'office_id'  => $team['office_id'],
        'team_id'    => $teamId,
        'status'     => 'Active',
        'created_at' => $now,
    ],
], 201);
