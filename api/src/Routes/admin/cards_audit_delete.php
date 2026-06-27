<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/cards/audit
 *
 * Delete specific card audit log entries by ID.
 * Body: { ids: ["id1", "id2", ...] }
 *
 * Super Admin only.
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete audit log entries', 403);
}

$body = ciq_json_body();
$ids  = $body['ids'] ?? [];

if (!is_array($ids) || count($ids) === 0) {
    ciq_error('bad_request', 'ids array is required and must not be empty', 400);
}

// Sanitise — only accept non-empty strings.
$ids = array_values(array_filter(array_map('strval', $ids), fn($v) => $v !== ''));
if (count($ids) === 0) {
    ciq_error('bad_request', 'no valid ids provided', 400);
}

$pdo = Db::pdo();

// Only delete entries that are card-related actions for safety.
$placeholders = implode(',', array_fill(0, count($ids), '?'));
$stmt = $pdo->prepare(
    "DELETE FROM audit_log
     WHERE id IN ($placeholders)
       AND (action LIKE 'admin.card%' OR action LIKE 'client.card%')"
);
$stmt->execute($ids);
$deleted = $stmt->rowCount();

ciq_json(['ok' => true, 'deleted' => $deleted]);
