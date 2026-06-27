<?php
declare(strict_types=1);

/**
 * POST /api/admin/offices
 *
 * Creates a new office. Optionally creates an Office Manager admin account in
 * the same atomic transaction (mirrors the SuperAdminPanel "New Office &
 * Manager" form which always pairs the two).
 *
 * Authorization: Super Admin only.
 *
 * Request body (JSON):
 *   name             string  required   Office name (must be globally unique)
 *   manager_name     string  optional   When present + manager_password, creates
 *                                       an Office Manager pinned to this office.
 *   manager_email    string  optional   Defaults to <slug>@chainiq.local when
 *                                       a manager is being created without one.
 *   manager_password string  optional   Plain text — bcrypt-hashed before insert.
 *
 * 201: { office: { id, name, created_at },
 *        manager: { id, name, email, role, office_id, status, created_at } | null }
 * 400: missing or invalid fields
 * 403: caller is not Super Admin
 * 409: office name already exists, or manager email already exists
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

// --- Auth + role gate ------------------------------------------------------
$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may create offices', 403);
}

// --- Body validation -------------------------------------------------------
$body = ciq_json_body();

$name = trim((string)($body['name'] ?? ''));
if ($name === '') {
    ciq_error('bad_request', 'name is required', 400);
}
if (mb_strlen($name) > 80) {
    ciq_error('bad_request', 'name must be 80 chars or fewer', 400);
}

$managerName     = isset($body['manager_name'])     ? trim((string)$body['manager_name'])     : '';
$managerEmail    = isset($body['manager_email'])    ? trim((string)$body['manager_email'])    : '';
$managerPassword = isset($body['manager_password']) ? (string)$body['manager_password']       : '';

$wantsManager = $managerName !== '' || $managerPassword !== '' || $managerEmail !== '';
if ($wantsManager) {
    if ($managerName === '')     { ciq_error('bad_request', 'manager_name is required when creating a manager', 400); }
    if ($managerPassword === '') { ciq_error('bad_request', 'manager_password is required when creating a manager', 400); }

    if ($managerEmail === '') {
        // Derive a default — slugify the name into a local-part.
        $slug = strtolower(preg_replace('/[^A-Za-z0-9]+/', '', $managerName) ?: 'manager');
        $managerEmail = $slug . '@chainiq.local';
    }
    if (!filter_var($managerEmail, FILTER_VALIDATE_EMAIL)) {
        ciq_error('bad_request', 'manager_email is not a valid email', 400);
    }
}

$pdo = Db::pdo();

// --- Pre-flight uniqueness checks (friendlier than catching the FK error) --
$dup = $pdo->prepare('SELECT 1 FROM offices WHERE name = :n COLLATE NOCASE LIMIT 1');
$dup->execute([':n' => $name]);
if ($dup->fetch()) {
    ciq_error('conflict', 'an office with that name already exists', 409);
}

if ($wantsManager) {
    $emailDup = $pdo->prepare('SELECT 1 FROM admins WHERE email = :e COLLATE NOCASE LIMIT 1');
    $emailDup->execute([':e' => $managerEmail]);
    if ($emailDup->fetch()) {
        ciq_error('conflict', 'an admin with that email already exists', 409);
    }
}

// --- Atomic write: office + (optional) manager + audit ---------------------
$now      = gmdate('Y-m-d\TH:i:s\Z');
$officeId = Ulid::generate();
$mgrId    = $wantsManager ? Ulid::generate() : null;

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO offices (id, name, created_at) VALUES (:id, :n, :ts)'
    )->execute([':id' => $officeId, ':n' => $name, ':ts' => $now]);

    if ($wantsManager) {
        $pdo->prepare(
            "INSERT INTO admins
                (id, name, email, password_hash, plain_password, role, office_id, team_id, status, created_at)
             VALUES
                (:id, :n, :e, :ph, :pw, 'Office Manager', :oid, NULL, 'Active', :ts)"
        )->execute([
            ':id'  => $mgrId,
            ':n'   => $managerName,
            ':e'   => $managerEmail,
            ':ph'  => Password::hash($managerPassword),
            ':pw'  => $managerPassword,
            ':oid' => $officeId,
            ':ts'  => $now,
        ]);
    }

    AuditLog::record([
        'action'          => 'admin.office_create',
        'actor_admin_id'  => $actor['id'],
        'actor_role'      => $actor['role'],
        'target_admin_id' => $mgrId,
        'after'           => array_filter([
            'office_id'    => $officeId,
            'office_name'  => $name,
            'manager_id'   => $mgrId,
            'manager_name' => $managerName ?: null,
        ]),
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

$response = [
    'office' => [
        'id'         => $officeId,
        'name'       => $name,
        'created_at' => $now,
    ],
    'manager' => $wantsManager ? [
        'id'         => $mgrId,
        'name'       => $managerName,
        'email'      => $managerEmail,
        'role'       => 'Office Manager',
        'office_id'  => $officeId,
        'team_id'    => null,
        'status'     => 'Active',
        'created_at' => $now,
    ] : null,
];

ciq_json($response, 201);
