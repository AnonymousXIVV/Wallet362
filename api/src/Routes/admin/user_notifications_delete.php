<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/users/{id}/notifications/delete
 *
 * Super Admin only. Permanently deletes one or more specific notifications
 * from a client user's inbox by their IDs.
 *
 * URL param (via $_GET['user_id']): the target user's ULID.
 * JSON body: { "ids": ["notif_id_1", "notif_id_2", ...] }
 *
 * 200: { ok: true, deleted: <int> }
 * 400: missing/invalid ids
 * 403: caller is not a Super Admin
 * 404: user not found or deleted
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'Only Super Admins may delete user notifications.', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user_id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'User not found or has been deleted.', 404);
}

$body = json_decode(file_get_contents('php://input'), true);
$ids  = $body['ids'] ?? null;

if (!is_array($ids) || count($ids) === 0) {
    ciq_error('bad_request', 'ids must be a non-empty array of notification IDs.', 400);
}

// Sanitise: keep only non-empty strings
$ids = array_values(array_filter(array_map('strval', $ids), fn($id) => $id !== ''));
if (count($ids) === 0) {
    ciq_error('bad_request', 'ids must contain at least one valid ID.', 400);
}

$pdo = Db::pdo();

// Build placeholders: DELETE only rows that belong to this user (silo protection)
$placeholders = implode(',', array_fill(0, count($ids), '?'));
$params       = array_merge([$userId], $ids);

$stmt = $pdo->prepare(
    "DELETE FROM notifications WHERE user_id = ? AND id IN ($placeholders)"
);
$stmt->execute($params);
$deleted = $stmt->rowCount();

ciq_json(['ok' => true, 'deleted' => $deleted]);
