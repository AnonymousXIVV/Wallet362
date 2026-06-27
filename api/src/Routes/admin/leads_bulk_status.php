<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/bulk-status
 *
 * Bulk suspend or re-activate leads. Super Admin / Office Manager / Team Leader only.
 *
 * Body:
 *   ids:    string[]  — lead IDs to update (1–500)
 *   status: string    — 'Active' | 'Suspended'
 *
 * 200 → { updated: N }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager', 'Team Leader'], true)) {
    ciq_error('forbidden', 'insufficient privileges to bulk-update lead status', 403);
}

$body   = ciq_json_body();
$ids    = $body['ids']    ?? null;
$status = $body['status'] ?? '';

if (!is_array($ids) || count($ids) === 0) {
    ciq_error('bad_request', 'ids must be a non-empty array', 400);
}
if (count($ids) > 500) {
    ciq_error('bad_request', 'cannot update more than 500 leads at once', 400);
}
if (!in_array($status, ['Active', 'Suspended'], true)) {
    ciq_error('bad_request', "status must be 'Active' or 'Suspended'", 400);
}

$pdo          = Db::pdo();
$placeholders = implode(',', array_fill(0, count($ids), '?'));
$now          = gmdate('Y-m-d\TH:i:s\Z');

$stmt = $pdo->prepare(
    "UPDATE users SET status = ?, updated_at = ?
      WHERE id IN ($placeholders) AND deleted_at IS NULL"
);
$stmt->execute([$status, $now, ...$ids]);
$updated = $stmt->rowCount();

AuditLog::record([
    'action'         => 'admin.leads_bulk_status',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'after'          => [
        'status'  => $status,
        'updated' => $updated,
        'count'   => count($ids),
    ],
]);

ciq_json(['updated' => $updated]);
