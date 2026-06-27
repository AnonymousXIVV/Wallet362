<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/cards/audit/all
 *
 * Clears ALL card-related audit log entries.
 * Super Admin only.
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may clear the audit log', 403);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    "DELETE FROM audit_log WHERE action LIKE 'admin.card%' OR action LIKE 'client.card%'"
);
$stmt->execute();
$deleted = $stmt->rowCount();

ciq_json(['ok' => true, 'deleted' => $deleted]);
