<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/audit/{id}   — delete a single audit log entry
 * DELETE /api/admin/audit        — clear the entire audit log (Super Admin only)
 *
 * 200: { deleted: true, entry_id: "..." }  or  { cleared: true, count: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete audit log entries', 403);
}

$pdo     = Db::pdo();
$entryId = trim((string)($_GET['entry_id'] ?? ''));

if ($entryId !== '') {
    // Delete a single audit entry.
    $stmt = $pdo->prepare('SELECT id FROM audit_log WHERE id = :id LIMIT 1');
    $stmt->execute([':id' => $entryId]);
    if (!$stmt->fetch()) {
        ciq_error('not_found', 'audit entry not found', 404);
    }
    $pdo->prepare('DELETE FROM audit_log WHERE id = :id')
        ->execute([':id' => $entryId]);
    ciq_json(['deleted' => true, 'entry_id' => $entryId]);
}

// Clear all audit entries.
$count = (int)$pdo->query('SELECT COUNT(*) FROM audit_log')->fetchColumn();
$pdo->exec('DELETE FROM audit_log');
ciq_json(['cleared' => true, 'count' => $count]);
