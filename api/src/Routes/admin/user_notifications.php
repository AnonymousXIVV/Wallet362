<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/notifications
 *
 * Returns the most recent notifications for a specific client user, allowing
 * admins to verify that sent notifications have reached the client's inbox.
 * Used primarily to seed the impersonation view with real notification data.
 *
 * URL param (via $_GET['user_id']): the target user's ULID.
 *
 * All admin roles may call this endpoint (silo check on the user row).
 *
 * 200: { notifications: [...], unread_count: <int> }
 * 404: user not found or deleted
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = (string)($_GET['user_id'] ?? '');

if ($userId === '') {
    ciq_error('bad_request', 'user_id is required', 400);
}

$pdo = Db::pdo();

$check = $pdo->prepare(
    'SELECT id FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1'
);
$check->execute([':id' => $userId]);
if (!$check->fetchColumn()) {
    ciq_error('not_found', 'User not found or has been deleted.', 404);
}

$stmt = $pdo->prepare(
    'SELECT id, kind, message, read_at, created_at
       FROM notifications
      WHERE user_id = :uid
      ORDER BY created_at DESC, id DESC
      LIMIT 50'
);
$stmt->execute([':uid' => $userId]);
$rows = $stmt->fetchAll();

$countStmt = $pdo->prepare(
    'SELECT COUNT(*) FROM notifications WHERE user_id = :uid AND read_at IS NULL'
);
$countStmt->execute([':uid' => $userId]);
$unread = (int)$countStmt->fetchColumn();

ciq_json([
    'notifications' => $rows,
    'unread_count'  => $unread,
]);
