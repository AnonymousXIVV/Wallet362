<?php
declare(strict_types=1);

/**
 * POST /api/admin/messages
 *
 * Send a chat message to a client as their agent. Also stamps every prior
 * client→agent message in the same thread as read in the same DB transaction
 * (the act of replying implicitly marks what you replied to as seen).
 *
 * Body (JSON):
 *   user_id  string  required — recipient client's id
 *   body     string  required — 1..4000 chars
 *
 * 201: {
 *   message:        { id, sender:'agent', body, created_at, read_at:null },
 *   marked_read:    <int>   // client messages stamped read by this call
 * }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

const CIQ_ADMIN_MSG_MAX_LEN = 4000;

$actor = AuthGuard::requireAdmin();
$body  = ciq_json_body();

$userId = trim((string)($body['user_id'] ?? ''));
$text   = trim((string)($body['body']    ?? ''));
if ($userId === '') { ciq_error('bad_request', 'user_id is required', 400); }
if ($text   === '') { ciq_error('bad_request', 'body is required', 400); }
if (mb_strlen($text) > CIQ_ADMIN_MSG_MAX_LEN) {
    ciq_error('bad_request', 'body exceeds ' . CIQ_ADMIN_MSG_MAX_LEN . ' characters', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo = Db::pdo();
$id  = Ulid::generate();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        "INSERT INTO messages (id, user_id, agent_id, sender, body, created_at, read_at)
         VALUES (:id, :uid, :aid, 'agent', :body, :now, NULL)"
    )->execute([
        ':id'   => $id,
        ':uid'  => $userId,
        ':aid'  => $actor['id'],
        ':body' => $text,
        ':now'  => $now,
    ]);

    // Replying = implicitly reading. Stamp every unread client msg in this
    // thread so the agent's "unread" badge clears in the same call.
    $upd = $pdo->prepare(
        "UPDATE messages
            SET read_at = :now
          WHERE user_id = :uid
            AND sender  = 'client'
            AND read_at IS NULL"
    );
    $upd->execute([':now' => $now, ':uid' => $userId]);
    $marked = $upd->rowCount();

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'message' => [
        'id'         => $id,
        'sender'     => 'agent',
        'body'       => $text,
        'created_at' => $now,
        'read_at'    => null,
    ],
    'marked_read' => $marked,
], 201);
