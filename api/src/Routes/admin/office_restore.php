<?php
declare(strict_types=1);

/**
 * POST /api/admin/offices/{id}/restore
 *
 * Clears deleted_at on a soft-deleted office.
 * Authorization: Super Admin only.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may restore offices', 403);
}

$officeId = trim((string)($_GET['office_id'] ?? ''));
if ($officeId === '') {
    ciq_error('bad_request', 'office id is required', 400);
}

$pdo = Db::pdo();
$stmt = $pdo->prepare('SELECT id, name, deleted_at FROM offices WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $officeId]);
$office = $stmt->fetch();
if (!$office) {
    ciq_error('not_found', 'office not found', 404);
}
if ($office['deleted_at'] === null) {
    ciq_error('conflict', 'office is not in the recycle bin', 409);
}

$pdo->prepare('UPDATE offices SET deleted_at = NULL WHERE id = :id')
    ->execute([':id' => $officeId]);

AuditLog::record([
    'action'         => 'admin.office_restore',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'after'          => ['id' => $officeId, 'name' => $office['name']],
]);

ciq_json(['ok' => true, 'office_id' => $officeId]);
