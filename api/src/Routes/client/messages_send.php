<?php
declare(strict_types=1);

/**
 * POST /api/client/messages
 *
 * Send a chat message to the assigned agent. If the user has no agent
 * assigned, the message is still recorded (agent_id NULL) so the unassigned
 * pool of admins can pick it up via the admin messages endpoint.
 *
 * Body (JSON):
 *   body  string  required  1..4000 chars
 *
 * 201: { message: { id, sender:'client', body, created_at, read_at:null } }
 * 400: missing/empty body, or body too long
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

const CIQ_MSG_MAX_LEN = 4000;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

$text = trim((string)($body['body'] ?? ''));
if ($text === '')                       { ciq_error('bad_request', 'body is required', 400); }
if (mb_strlen($text) > CIQ_MSG_MAX_LEN) { ciq_error('bad_request', 'body exceeds ' . CIQ_MSG_MAX_LEN . ' characters', 400); }

$pdo = Db::pdo();
$id  = Ulid::generate();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->prepare(
    "INSERT INTO messages (id, user_id, agent_id, sender, body, created_at, read_at)
     VALUES (:id, :uid, :aid, 'client', :body, :now, NULL)"
)->execute([
    ':id'   => $id,
    ':uid'  => $user['id'],
    ':aid'  => $user['agent_id'] ?? null,
    ':body' => $text,
    ':now'  => $now,
]);

\CIQ\Lib\AdminNotify::emitForUser(
    $user['id'],
    'message',
    "New message from {$user['name']}",
    mb_strimwidth($text, 0, 120, '…'),
    'message',
    $id
);

ciq_json([
    'message' => [
        'id'         => $id,
        'sender'     => 'client',
        'body'       => $text,
        'created_at' => $now,
        'read_at'    => null,
    ],
], 201);
