<?php
declare(strict_types=1);

/**
 * POST /api/admin/teams
 *
 * Creates a new team inside an office. Optionally creates a Team Leader
 * admin pinned to the team in the same atomic transaction.
 *
 * Authorization:
 *   Super Admin   — any office
 *   Office Mgr    — only own office
 *   Team Leader   — 403
 *   Agent         — 403
 *
 * Request body (JSON):
 *   office_id        string  required
 *   name             string  required, 1..80 chars, unique within office
 *   max_size         int     optional, default 10, range 1..200
 *   leader_name      string  optional   when present + leader_password, creates a TL
 *   leader_email     string  optional   defaults to slug@chainiq.local
 *   leader_password  string  optional   plain text — bcrypt-hashed before insert
 *
 * 201: { team: {...}, leader: {...} | null }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$actor      = AuthGuard::requireAdmin();
$role       = $actor['role'];
$callerOffice = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may create teams', 403);
}
if ($role === 'Office Manager' && $callerOffice === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

$body = ciq_json_body();

$officeId = trim((string)($body['office_id'] ?? ''));
$name     = trim((string)($body['name']      ?? ''));
$maxSize  = isset($body['max_size']) ? (int)$body['max_size'] : 10;

if ($officeId === '') { ciq_error('bad_request', 'office_id is required', 400); }
if ($name === '')     { ciq_error('bad_request', 'name is required', 400); }
if (mb_strlen($name) > 80) {
    ciq_error('bad_request', 'name must be 80 chars or fewer', 400);
}
if ($maxSize < 1 || $maxSize > 200) {
    ciq_error('bad_request', 'max_size must be between 1 and 200', 400);
}

// OM may only create teams in their own office.
if ($role === 'Office Manager' && $officeId !== $callerOffice) {
    ciq_error('forbidden', 'cannot create teams in another office', 403);
}

$leaderName     = isset($body['leader_name'])     ? trim((string)$body['leader_name'])     : '';
$leaderEmail    = isset($body['leader_email'])    ? trim((string)$body['leader_email'])    : '';
$leaderPassword = isset($body['leader_password']) ? (string)$body['leader_password']       : '';

$wantsLeader = $leaderName !== '' || $leaderPassword !== '' || $leaderEmail !== '';
if ($wantsLeader) {
    if ($leaderName === '')     { ciq_error('bad_request', 'leader_name is required when creating a leader', 400); }
    if ($leaderPassword === '') { ciq_error('bad_request', 'leader_password is required when creating a leader', 400); }

    if ($leaderEmail === '') {
        $slug = strtolower(preg_replace('/[^A-Za-z0-9]+/', '', $leaderName) ?: 'leader');
        $leaderEmail = $slug . '@chainiq.local';
    }
    if (!filter_var($leaderEmail, FILTER_VALIDATE_EMAIL)) {
        ciq_error('bad_request', 'leader_email is not a valid email', 400);
    }
}

$pdo = Db::pdo();

// Office exists?
$officeStmt = $pdo->prepare('SELECT id, name FROM offices WHERE id = :id LIMIT 1');
$officeStmt->execute([':id' => $officeId]);
$office = $officeStmt->fetch();
if (!$office) {
    ciq_error('not_found', 'office not found', 404);
}

// Team name unique within office.
$dup = $pdo->prepare(
    'SELECT 1 FROM teams WHERE office_id = :oid AND name = :n COLLATE NOCASE LIMIT 1'
);
$dup->execute([':oid' => $officeId, ':n' => $name]);
if ($dup->fetch()) {
    ciq_error('conflict', 'a team with that name already exists in this office', 409);
}

if ($wantsLeader) {
    $emailDup = $pdo->prepare('SELECT 1 FROM admins WHERE email = :e COLLATE NOCASE LIMIT 1');
    $emailDup->execute([':e' => $leaderEmail]);
    if ($emailDup->fetch()) {
        ciq_error('conflict', 'an admin with that email already exists', 409);
    }
}

$now      = gmdate('Y-m-d\TH:i:s\Z');
$teamId   = Ulid::generate();
$leaderId = $wantsLeader ? Ulid::generate() : null;

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO teams (id, office_id, name, max_size, created_at)
         VALUES (:id, :oid, :n, :ms, :ts)'
    )->execute([
        ':id'  => $teamId,
        ':oid' => $officeId,
        ':n'   => $name,
        ':ms'  => $maxSize,
        ':ts'  => $now,
    ]);

    if ($wantsLeader) {
        $pdo->prepare(
            "INSERT INTO admins
                (id, name, email, password_hash, plain_password, role, office_id, team_id, status, created_at)
             VALUES
                (:id, :n, :e, :ph, :pw, 'Team Leader', :oid, :tid, 'Active', :ts)"
        )->execute([
            ':id'  => $leaderId,
            ':n'   => $leaderName,
            ':e'   => $leaderEmail,
            ':ph'  => Password::hash($leaderPassword),
            ':pw'  => $leaderPassword,
            ':oid' => $officeId,
            ':tid' => $teamId,
            ':ts'  => $now,
        ]);
    }

    AuditLog::record([
        'action'          => 'admin.team_create',
        'actor_admin_id'  => $actor['id'],
        'actor_role'      => $role,
        'target_admin_id' => $leaderId,
        'after'           => array_filter([
            'team_id'    => $teamId,
            'team_name'  => $name,
            'office_id'  => $officeId,
            'max_size'   => $maxSize,
            'leader_id'  => $leaderId,
            'leader_name'=> $leaderName ?: null,
        ]),
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'team' => [
        'id'         => $teamId,
        'name'       => $name,
        'office_id'  => $officeId,
        'max_size'   => $maxSize,
        'created_at' => $now,
    ],
    'leader' => $wantsLeader ? [
        'id'         => $leaderId,
        'name'       => $leaderName,
        'email'      => $leaderEmail,
        'role'       => 'Team Leader',
        'office_id'  => $officeId,
        'team_id'    => $teamId,
        'status'     => 'Active',
        'created_at' => $now,
    ] : null,
], 201);
