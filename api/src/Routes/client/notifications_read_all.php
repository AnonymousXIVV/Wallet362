<?php
declare(strict_types=1);

/**
 * POST /api/client/notifications/read-all
 *
 * Marks every unread notification for this user as read, in one statement.
 * Idempotent — calling it on an already-clean inbox is a no-op that returns
 * `marked: 0`. We return the new `unread_count` (always 0 today, but explicit
 * so the client can sync without a follow-up GET) for the badge.
 *
 * 200: { ok: true, marked: <int>, unread_count: 0 }
 * 401: missing / invalid / expired token, or wrong audience
 * 403: account suspended / blocked
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();
$now  = gmdate('Y-m-d\TH:i:s\Z');

$stmt = $pdo->prepare(
    'UPDATE notifications
        SET read_at = :now
      WHERE user_id  = :uid
        AND read_at IS NULL'
);
$stmt->execute([':uid' => $user['id'], ':now' => $now]);
$marked = $stmt->rowCount();

ciq_json([
    'ok'           => true,
    'marked'       => $marked,
    'unread_count' => 0,
]);
