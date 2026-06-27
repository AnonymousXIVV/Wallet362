<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/notifications/sent-log/{id}
 *
 * Recalls a previously-sent notification batch.
 *
 * Behaviour:
 *   1. Deletes all UNREAD client notification rows that share the log entry's
 *      log_id (i.e. created by that specific send action and not yet read).
 *   2. Stamps recalled_at + recalled_count on the sent_notifications_log row
 *      so the history panel can show a "recalled" badge.
 *
 * Already-read notifications are left intact — the client has already seen
 * the message so removing it would be confusing. The response tells the
 * admin how many were removed vs already read.
 *
 * Only Super Admins and Office Managers may recall.
 *
 * 200: { ok: true, recalled: <int>, already_read: <int> }
 * 404: log entry not found
 * 409: already recalled
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$allowedRoles = ['Super Admin', 'Office Manager'];
if (!in_array($actor['role'], $allowedRoles, true)) {
    ciq_error('forbidden', 'Only Super Admins and Office Managers can recall notifications.', 403);
}

$logId = trim((string)($_GET['log_id'] ?? ''));
if ($logId === '') {
    ciq_error('bad_request', 'log_id is required.', 400);
}

$pdo = Db::pdo();

// Load the log entry.
$logRow = $pdo->prepare(
    'SELECT id, recalled_at, recipient_count FROM sent_notifications_log WHERE id = :id LIMIT 1'
);
$logRow->execute([':id' => $logId]);
$entry = $logRow->fetch();

if (!$entry) {
    ciq_error('not_found', 'Sent notification log entry not found.', 404);
}

if ($entry['recalled_at'] !== null) {
    ciq_error('conflict', 'This notification has already been recalled.', 409);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Count & delete unread notifications linked to this log entry.
    $countStmt = $pdo->prepare(
        'SELECT COUNT(*) FROM notifications WHERE log_id = :lid AND read_at IS NULL'
    );
    $countStmt->execute([':lid' => $logId]);
    $unreadCount = (int)$countStmt->fetchColumn();

    $delStmt = $pdo->prepare(
        'DELETE FROM notifications WHERE log_id = :lid AND read_at IS NULL'
    );
    $delStmt->execute([':lid' => $logId]);

    // Count how many were already read (for feedback).
    $readStmt = $pdo->prepare(
        'SELECT COUNT(*) FROM notifications WHERE log_id = :lid AND read_at IS NOT NULL'
    );
    $readStmt->execute([':lid' => $logId]);
    $alreadyRead = (int)$readStmt->fetchColumn();

    // Stamp the log entry as recalled.
    $upd = $pdo->prepare(
        'UPDATE sent_notifications_log
            SET recalled_at = :now, recalled_count = :count
          WHERE id = :id'
    );
    $upd->execute([':now' => $now, ':count' => $unreadCount, ':id' => $logId]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true, 'recalled' => $unreadCount, 'already_read' => $alreadyRead]);
