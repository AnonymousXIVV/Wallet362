<?php
declare(strict_types=1);

/**
 * POST /api/client/messages/read
 *
 * Marks every agent message in this user's thread as read by the client.
 * Idempotent — calling on a clean inbox is a no-op.
 *
 * 200: { ok: true, marked: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();
$now  = gmdate('Y-m-d\TH:i:s\Z');

$stmt = $pdo->prepare(
    "UPDATE messages
        SET read_at = :now
      WHERE user_id = :uid
        AND sender  = 'agent'
        AND read_at IS NULL"
);
$stmt->execute([':now' => $now, ':uid' => $user['id']]);

ciq_json(['ok' => true, 'marked' => $stmt->rowCount()]);
