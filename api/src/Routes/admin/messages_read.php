<?php
declare(strict_types=1);

/**
 * POST /api/admin/messages/read
 *
 * Marks all unread CLIENT messages in a thread as read by the agent.
 * Mirrors the client-side mark-read endpoint. Idempotent.
 *
 * Body (JSON):
 *   user_id  string  required — the client whose thread to mark as read
 *
 * 200: { ok: true, marked: <int> }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$body  = ciq_json_body();

$userId = trim((string)($body['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user_id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$upd = $pdo->prepare(
    "UPDATE messages
        SET read_at = :now
      WHERE user_id = :uid
        AND sender  = 'client'
        AND read_at IS NULL"
);
$upd->execute([':now' => $now, ':uid' => $userId]);

ciq_json([
    'ok'     => true,
    'marked' => $upd->rowCount(),
]);
