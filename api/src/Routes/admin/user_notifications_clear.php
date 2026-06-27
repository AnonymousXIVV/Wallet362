<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/users/{id}/notifications/clear
 *
 * Super Admin only. Permanently deletes every notification from a client
 * user's inbox, effectively wiping their notification section clean.
 *
 * URL param (via $_GET['user_id']): the target user's ULID.
 *
 * 200: { ok: true, deleted: <int> }
 * 403: caller is not a Super Admin
 * 404: user not found or deleted
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'Only Super Admins may clear user notifications.', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user_id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'User not found or has been deleted.', 404);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare('DELETE FROM notifications WHERE user_id = :uid');
$stmt->execute([':uid' => $userId]);
$deleted = $stmt->rowCount();

ciq_json(['ok' => true, 'deleted' => $deleted]);
