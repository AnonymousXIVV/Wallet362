<?php
declare(strict_types=1);

/**
 * GET /api/client/presence
 *
 * Returns the current presence status of the agent assigned to this client's
 * support thread. The agent heartbeats via POST /api/admin/messages/presence.
 *
 * 200: {
 *   online:    bool  — agent's last_seen_at is within the last 60 seconds
 *   is_typing: bool  — agent is typing and last_seen_at within 10 seconds
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT is_typing, last_seen_at FROM chat_presence WHERE user_id = :uid LIMIT 1'
);
$stmt->execute([':uid' => $user['id']]);
$row = $stmt->fetch();

$online   = false;
$isTyping = false;

if ($row) {
    $lastSeen = strtotime((string)$row['last_seen_at']);
    $elapsed  = time() - $lastSeen;
    $online   = $elapsed <= 60;
    $isTyping = (bool)$row['is_typing'] && $elapsed <= 10;
}

ciq_json(['online' => $online, 'is_typing' => $isTyping]);
