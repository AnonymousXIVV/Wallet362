<?php
declare(strict_types=1);

/**
 * POST /api/admin/messages/presence
 *
 * Agent heartbeat — reports online status and typing indicator for a specific
 * client thread. The client polls GET /api/client/presence to read this.
 *
 * Body (JSON):
 *   user_id   string  required — the client whose thread the agent is viewing
 *   is_typing bool    optional — true while agent is composing (default false)
 *
 * 200: { ok: true }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor    = AuthGuard::requireAdmin();
$body     = ciq_json_body();

$userId   = trim((string)($body['user_id']   ?? ''));
$isTyping = !empty($body['is_typing']) ? 1 : 0;

if ($userId === '') {
    ciq_error('bad_request', 'user_id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->prepare(
    "INSERT INTO chat_presence (user_id, is_typing, last_seen_at)
     VALUES (:uid, :typing, :now)
     ON CONFLICT(user_id) DO UPDATE SET
         is_typing    = excluded.is_typing,
         last_seen_at = excluded.last_seen_at"
)->execute([':uid' => $userId, ':typing' => $isTyping, ':now' => $now]);

ciq_json(['ok' => true]);
