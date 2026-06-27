<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/notifications/sent-log
 *
 * Hard-deletes all sent-notification log entries (Super Admin only).
 * Also deletes associated client notifications where the log_id still points
 * to one of these entries (cascades via ON DELETE SET NULL, so client
 * notifications are kept but the log reference is cleared).
 *
 * 200: { cleared: true, count: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may clear the notifications sent log', 403);
}

$pdo = Db::pdo();

$count = (int)$pdo->query('SELECT COUNT(*) FROM sent_notifications_log')->fetchColumn();
$pdo->exec('DELETE FROM sent_notifications_log');

ciq_json(['cleared' => true, 'count' => $count]);
