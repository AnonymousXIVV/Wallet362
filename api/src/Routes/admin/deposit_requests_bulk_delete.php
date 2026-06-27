<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/deposit-requests/bulk
 *
 * Permanently deletes up to 200 deposit request rows. Super Admin only.
 * Intended for cleaning up rejected / cancelled history entries in bulk.
 *
 * Body:
 *   ids: string[]  — deposit_request IDs (1–200)
 *
 * 200 → { deleted: N }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may bulk-delete deposit requests', 403);
}

$body = ciq_json_body();
$ids  = $body['ids'] ?? null;

if (!is_array($ids) || count($ids) === 0) {
    ciq_error('bad_request', 'ids must be a non-empty array', 400);
}
if (count($ids) > 200) {
    ciq_error('bad_request', 'cannot delete more than 200 items at once', 400);
}

$pdo          = Db::pdo();
$placeholders = implode(',', array_fill(0, count($ids), '?'));

$stmt = $pdo->prepare("DELETE FROM deposit_requests WHERE id IN ($placeholders)");
$stmt->execute(array_values($ids));
$deleted = $stmt->rowCount();

AuditLog::record([
    'action'         => 'admin.deposit_requests_bulk_delete',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'after'          => ['deleted' => $deleted, 'requested' => count($ids)],
]);

ciq_json(['deleted' => $deleted]);
