<?php
declare(strict_types=1);

/**
 * PATCH /api/admin/offices/{id}
 *
 * Renames an office. Only field currently mutable.
 *
 * Authorization: Super Admin only.
 *
 * URL segment: {id} → $_GET['office_id'] (set by the front controller).
 *
 * Request body (JSON):
 *   name  string  required, 1..80 chars, unique (case-insensitive)
 *
 * 200: { office: { id, name, created_at } }
 * 400: invalid body
 * 403: caller is not Super Admin
 * 404: office not found
 * 409: another office already uses that name
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may rename offices', 403);
}

$officeId = trim((string)($_GET['office_id'] ?? ''));
if ($officeId === '') {
    ciq_error('bad_request', 'office id is required', 400);
}

$body = ciq_json_body();
$name = trim((string)($body['name'] ?? ''));
if ($name === '') {
    ciq_error('bad_request', 'name is required', 400);
}
if (mb_strlen($name) > 80) {
    ciq_error('bad_request', 'name must be 80 chars or fewer', 400);
}

$pdo = Db::pdo();

$stmt = $pdo->prepare('SELECT id, name, created_at FROM offices WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $officeId]);
$office = $stmt->fetch();
if (!$office) {
    ciq_error('not_found', 'office not found', 404);
}

// Uniqueness — exclude self.
$dup = $pdo->prepare(
    'SELECT 1 FROM offices WHERE name = :n COLLATE NOCASE AND id <> :id LIMIT 1'
);
$dup->execute([':n' => $name, ':id' => $officeId]);
if ($dup->fetch()) {
    ciq_error('conflict', 'an office with that name already exists', 409);
}

$pdo->beginTransaction();
try {
    $pdo->prepare('UPDATE offices SET name = :n WHERE id = :id')
        ->execute([':n' => $name, ':id' => $officeId]);

    AuditLog::record([
        'action'         => 'admin.office_update',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => ['name' => $office['name']],
        'after'          => ['name' => $name],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'office' => [
        'id'         => $officeId,
        'name'       => $name,
        'created_at' => $office['created_at'],
    ],
]);
