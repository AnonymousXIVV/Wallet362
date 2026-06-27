<?php
declare(strict_types=1);

/**
 * POST /api/client/notifications/{id}/read
 *
 * Marks one notification as read for the authenticated client.
 *
 * 200: { ok: true, unread_count: <int> }
 * 404: notification not found
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$nid  = trim((string)($_GET['notification_id'] ?? ''));
if ($nid === '') {
    ciq_error('bad_request', 'notification id is required', 400);
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$stmt = $pdo->prepare(
    'UPDATE notifications SET read_at = :now
      WHERE id = :id AND user_id = :uid AND read_at IS NULL'
);
$stmt->execute([':id' => $nid, ':uid' => $user['id'], ':now' => $now]);

if ($stmt->rowCount() === 0) {
    $check = $pdo->prepare('SELECT id FROM notifications WHERE id = :id AND user_id = :uid LIMIT 1');
    $check->execute([':id' => $nid, ':uid' => $user['id']]);
    if (!$check->fetch()) {
        ciq_error('not_found', 'notification not found', 404);
    }
}

$countStmt = $pdo->prepare(
    'SELECT COUNT(*) FROM notifications WHERE user_id = :uid AND read_at IS NULL'
);
$countStmt->execute([':uid' => $user['id']]);

ciq_json([
    'ok'           => true,
    'unread_count' => (int)$countStmt->fetchColumn(),
]);
