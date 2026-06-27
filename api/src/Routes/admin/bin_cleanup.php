<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/bin/cleanup
 *
 * Permanently removes soft-deleted leads whose deleted_at is older than
 * `older_than_days` days. Super Admin only.
 *
 * Body:
 *   older_than_days: int  — defaults to 30; range 1–3650
 *
 * 200 → { deleted: N, older_than_days: N }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may run bin cleanup', 403);
}

$body = ciq_json_body();
$days = isset($body['older_than_days']) ? (int)$body['older_than_days'] : 30;

if ($days < 1 || $days > 3650) {
    ciq_error('bad_request', 'older_than_days must be between 1 and 3650', 400);
}

$pdo    = Db::pdo();
$cutoff = gmdate('Y-m-d\TH:i:s\Z', (int)(time() - ($days * 86400)));

$stmt = $pdo->prepare(
    "SELECT id FROM users WHERE deleted_at IS NOT NULL AND deleted_at < ? LIMIT 500"
);
$stmt->execute([$cutoff]);
$toDelete = $stmt->fetchAll(\PDO::FETCH_COLUMN, 0);

if (count($toDelete) === 0) {
    ciq_json(['deleted' => 0, 'older_than_days' => $days]);
    exit;
}

$placeholders = implode(',', array_fill(0, count($toDelete), '?'));

$pdo->beginTransaction();
try {
    // Card audit log entries — not cascaded via FK, must be purged explicitly.
    $pdo->prepare(
        "DELETE FROM audit_log
          WHERE target_user_id IN ($placeholders)
            AND (action LIKE 'admin.card%' OR action LIKE 'client.card%')"
    )->execute($toDelete);

    // Notifications and signup requests — similar story.
    $pdo->prepare("DELETE FROM notifications   WHERE user_id IN ($placeholders)")->execute($toDelete);
    $pdo->prepare("DELETE FROM signup_requests WHERE user_id IN ($placeholders)")->execute($toDelete);

    // Delete the user rows; ON DELETE CASCADE cleans up balances, transactions,
    // kyc_documents, cards, messages, deposit_requests, withdrawals, etc.
    $pdo->prepare("DELETE FROM users WHERE id IN ($placeholders)")->execute($toDelete);

    AuditLog::record([
        'action'         => 'admin.bin_cleanup',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'after'          => [
            'deleted'         => count($toDelete),
            'older_than_days' => $days,
            'cutoff'          => $cutoff,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['deleted' => count($toDelete), 'older_than_days' => $days]);
