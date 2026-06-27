<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/bin/purge-all
 *
 * Permanently deletes ALL (or a selected subset of) soft-deleted leads in a
 * single atomic operation. Designed to power the "Empty Bin" button without
 * firing one DELETE per lead.
 *
 * Authorization: Super Admin only.
 *
 * Body (JSON, all optional):
 *   ids  string[]   If provided, only those IDs are deleted. Each must be
 *                   soft-deleted; non-deleted or missing IDs are silently
 *                   skipped (no 409 — this is bulk, not single-item).
 *                   If omitted / empty array, ALL soft-deleted users are
 *                   purged (max 500 per call for safety).
 *
 * 200 → { deleted: N, ids: [...deleted ids] }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may purge the bin', 403);
}

$body      = ciq_json_body();
$requestedIds = isset($body['ids']) && is_array($body['ids'])
    ? array_values(array_filter(array_map('strval', $body['ids']), static fn ($s) => $s !== ''))
    : [];

$pdo = Db::pdo();

if (count($requestedIds) > 0) {
    // Selective purge: only those IDs that are actually soft-deleted.
    $placeholders = implode(',', array_fill(0, count($requestedIds), '?'));
    $stmt = $pdo->prepare(
        "SELECT id FROM users
          WHERE deleted_at IS NOT NULL AND id IN ($placeholders)
          LIMIT 500"
    );
    $stmt->execute($requestedIds);
} else {
    // Full purge: all soft-deleted rows, capped at 500 per call.
    $stmt = $pdo->prepare(
        "SELECT id FROM users WHERE deleted_at IS NOT NULL LIMIT 500"
    );
    $stmt->execute();
}

$toDelete = $stmt->fetchAll(\PDO::FETCH_COLUMN, 0);

if (count($toDelete) === 0) {
    ciq_json(['deleted' => 0, 'ids' => []]);
    exit;
}

$placeholders = implode(',', array_fill(0, count($toDelete), '?'));

$pdo->beginTransaction();
try {
    // Card audit log entries (ON DELETE SET NULL survives user delete — purge explicitly).
    $pdo->prepare(
        "DELETE FROM audit_log
          WHERE target_user_id IN ($placeholders)
            AND (action LIKE 'admin.card%' OR action LIKE 'client.card%')"
    )->execute($toDelete);

    // Notifications and signup requests (same story).
    $pdo->prepare("DELETE FROM notifications   WHERE user_id IN ($placeholders)")->execute($toDelete);
    $pdo->prepare("DELETE FROM signup_requests WHERE user_id IN ($placeholders)")->execute($toDelete);

    // Hard-delete user rows; ON DELETE CASCADE cleans balances, transactions,
    // kyc_documents, cards, messages, deposit_requests, withdrawals, etc.
    $pdo->prepare("DELETE FROM users WHERE id IN ($placeholders)")->execute($toDelete);

    AuditLog::record([
        'action'         => 'admin.leads_bin_purge_all',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'after'          => [
            'deleted'      => count($toDelete),
            'selective'    => count($requestedIds) > 0,
            'ids_sample'   => array_slice($toDelete, 0, 10),
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['deleted' => count($toDelete), 'ids' => $toDelete]);
