<?php
declare(strict_types=1);

/**
 * PATCH /api/admin/staff/{id}
 *
 * Mutates a staff record. Mutable fields:
 *   name, password, team_id (Agent move within own office only)
 *
 * Authorization:
 *   Super Admin   — any staff (cannot change a Super Admin's role/office/team)
 *   Office Mgr    — only staff inside own office
 *                  - can move Agents between teams in own office
 *                  - cannot touch other Office Managers besides themselves
 *   Team Leader   — only Agents in own team (rename / password only, no team move)
 *   Agent         — only own record (name + password)
 *
 * URL segment: {id} → $_GET['staff_id']
 *
 * Request body (JSON, at least one field required):
 *   name      string  1..80
 *   password  string  non-empty (will be bcrypt-hashed)
 *   team_id   string  target team id (Agent only)
 *
 * 200: { staff: { id, name, email, role, office_id, team_id, status, ... } }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$actor        = AuthGuard::requireAdmin();
$role         = $actor['role'];
$callerId     = $actor['id'];
$callerOffice = $actor['office_id'] ?? null;
$callerTeam   = $actor['team_id']   ?? null;

$staffId = trim((string)($_GET['staff_id'] ?? ''));
if ($staffId === '') {
    ciq_error('bad_request', 'staff id is required', 400);
}

$body = ciq_json_body();

$nameProvided     = array_key_exists('name', $body);
$passwordProvided = array_key_exists('password', $body);
$teamProvided     = array_key_exists('team_id', $body);
$emailProvided    = array_key_exists('email', $body);

if (!$nameProvided && !$passwordProvided && !$teamProvided && !$emailProvided) {
    ciq_error('bad_request', 'provide at least one of: name, email, password, team_id', 400);
}

$pdo = Db::pdo();

$targetStmt = $pdo->prepare(
    'SELECT id, name, email, role, office_id, team_id, status, last_login_at, created_at
       FROM admins WHERE id = :id LIMIT 1'
);
$targetStmt->execute([':id' => $staffId]);
$target = $targetStmt->fetch();
if (!$target) {
    ciq_error('not_found', 'staff not found', 404);
}

// --- Authorization rules ---------------------------------------------------
$isSelf = $callerId === $staffId;

if ($target['role'] === 'Super Admin' && !$isSelf) {
    ciq_error('forbidden', 'cannot edit another Super Admin', 403);
}

switch ($role) {
    case 'Super Admin':
        // Allowed.
        break;

    case 'Office Manager':
        if (!$isSelf) {
            // OM may edit Team Leaders and Agents in own office, but not other OMs.
            if ($target['role'] === 'Office Manager') {
                ciq_error('forbidden', 'cannot edit another Office Manager', 403);
            }
            if ($target['office_id'] !== $callerOffice) {
                ciq_error('forbidden', 'staff is not in your office', 403);
            }
        }
        break;

    case 'Team Leader':
        if (!$isSelf) {
            if ($target['role'] !== 'Agent' || $target['team_id'] !== $callerTeam) {
                ciq_error('forbidden', 'team leaders may only edit agents in their own team', 403);
            }
            if ($teamProvided) {
                ciq_error('forbidden', 'team leaders may not move agents between teams', 403);
            }
        }
        break;

    case 'Agent':
        if (!$isSelf) {
            ciq_error('forbidden', 'agents may only edit their own record', 403);
        }
        if ($teamProvided) {
            ciq_error('forbidden', 'agents may not change their team', 403);
        }
        break;

    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}

// --- Validate field values -------------------------------------------------
$updates = [];
$before  = [];
$after   = [];

if ($nameProvided) {
    $name = trim((string)$body['name']);
    if ($name === '') {
        ciq_error('bad_request', 'name cannot be empty', 400);
    }
    if (mb_strlen($name) > 80) {
        ciq_error('bad_request', 'name must be 80 chars or fewer', 400);
    }
    $updates['name']  = $name;
    $before['name']   = $target['name'];
    $after['name']    = $name;
}

if ($emailProvided) {
    $email = trim((string)$body['email']);
    if ($email === '') {
        ciq_error('bad_request', 'email cannot be empty', 400);
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        ciq_error('bad_request', 'email is not valid', 400);
    }
    if (mb_strlen($email) > 120) {
        ciq_error('bad_request', 'email must be 120 chars or fewer', 400);
    }
    $dupStmt = $pdo->prepare('SELECT id FROM admins WHERE email = :email AND id != :id LIMIT 1');
    $dupStmt->execute([':email' => $email, ':id' => $staffId]);
    if ($dupStmt->fetch()) {
        ciq_error('conflict', 'email is already in use by another account', 409);
    }
    $updates['email']  = $email;
    $before['email']   = $target['email'] ?? null;
    $after['email']    = $email;
}

if ($passwordProvided) {
    $password = (string)$body['password'];
    if ($password === '') {
        ciq_error('bad_request', 'password cannot be empty', 400);
    }
    if (mb_strlen($password) < 8) {
        ciq_error('bad_request', 'password must be at least 8 characters', 400);
    }
    $updates['password_hash']  = Password::hash($password);
    $updates['plain_password'] = $password;
    $after['password_changed'] = true;
}

$newOfficeId = $target['office_id'];
$newTeamId   = $target['team_id'];

if ($teamProvided) {
    if ($target['role'] !== 'Agent') {
        ciq_error('bad_request', 'only Agent records can be moved between teams', 400);
    }
    $newTeamId = trim((string)$body['team_id']);
    if ($newTeamId === '') {
        ciq_error('bad_request', 'team_id cannot be empty', 400);
    }
    $teamStmt = $pdo->prepare('SELECT id, office_id, max_size FROM teams WHERE id = :id LIMIT 1');
    $teamStmt->execute([':id' => $newTeamId]);
    $newTeam = $teamStmt->fetch();
    if (!$newTeam) {
        ciq_error('not_found', 'destination team not found', 404);
    }
    // OM may only move within own office.
    if ($role === 'Office Manager' && $newTeam['office_id'] !== $callerOffice) {
        ciq_error('forbidden', 'destination team is in another office', 403);
    }
    // Capacity check (skip if it's the same team — no-op move).
    if ($newTeamId !== $target['team_id']) {
        $countStmt = $pdo->prepare(
            "SELECT COUNT(*) FROM admins WHERE team_id = :tid AND role = 'Agent'"
        );
        $countStmt->execute([':tid' => $newTeamId]);
        $live = (int)$countStmt->fetchColumn();
        if ($live >= (int)$newTeam['max_size']) {
            ciq_error(
                'conflict',
                sprintf('destination team is at capacity (%d / %d)', $live, (int)$newTeam['max_size']),
                409
            );
        }
    }

    $newOfficeId = $newTeam['office_id'];
    $updates['office_id'] = $newOfficeId;
    $updates['team_id']   = $newTeamId;
    $before['office_id']  = $target['office_id'];
    $before['team_id']    = $target['team_id'];
    $after['office_id']   = $newOfficeId;
    $after['team_id']     = $newTeamId;
}

if ($updates === []) {
    ciq_error('bad_request', 'no valid fields to update', 400);
}

// --- Build UPDATE statement -----------------------------------------------
$setParts = [];
$params   = [':id' => $staffId];
foreach ($updates as $col => $val) {
    $setParts[]      = "$col = :$col";
    $params[":$col"] = $val;
}
$sql = 'UPDATE admins SET ' . implode(', ', $setParts) . ' WHERE id = :id';

$pdo->beginTransaction();
try {
    $pdo->prepare($sql)->execute($params);

    AuditLog::record([
        'action'          => 'admin.staff_update',
        'actor_admin_id'  => $callerId,
        'actor_role'      => $role,
        'target_admin_id' => $staffId,
        'before'          => $before,
        'after'           => $after,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// Re-read the row so we return canonical values (including plain_password).
$freshStmt = $pdo->prepare(
    'SELECT id, name, email, role, office_id, team_id, status, last_login_at, created_at, plain_password
       FROM admins WHERE id = :id LIMIT 1'
);
$freshStmt->execute([':id' => $staffId]);
$fresh = $freshStmt->fetch();

ciq_json([
    'staff' => [
        'id'             => $fresh['id'],
        'name'           => $fresh['name'],
        'email'          => $fresh['email'],
        'role'           => $fresh['role'],
        'office_id'      => $fresh['office_id'],
        'team_id'        => $fresh['team_id'],
        'status'         => $fresh['status'],
        'last_login_at'  => $fresh['last_login_at'],
        'created_at'     => $fresh['created_at'],
        'plain_password' => $fresh['plain_password'],
    ],
]);
