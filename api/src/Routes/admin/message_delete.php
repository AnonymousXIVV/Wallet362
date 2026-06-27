<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/messages/{id}
 *
 * Hard-deletes a single message. The deletion is mutual — once gone the
 * row is no longer returned to the client either, so the next 3-second
 * poll on the client makes the bubble disappear from their view too.
 *
 * Access: admin must be allowed to see the message's user (silo check).
 *
 * 200: { ok: true, deleted: 1 }
 * 404: message not found OR user not visible to this admin
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$id    = trim((string)($_GET['message_id'] ?? ''));
if ($id === '') {
    ciq_error('bad_request', 'message_id is required', 400);
}

$pdo = Db::pdo();

$row = $pdo->prepare('SELECT id, user_id FROM messages WHERE id = :id LIMIT 1');
$row->execute([':id' => $id]);
$msg = $row->fetch();
if (!$msg) {
    ciq_error('not_found', 'message not found', 404);
}

$user = UserAcl::fetchVisibleUser($actor, (string)$msg['user_id']);
if (!$user) {
    ciq_error('not_found', 'message not found', 404);
}

$del = $pdo->prepare('DELETE FROM messages WHERE id = :id');
$del->execute([':id' => $id]);

ciq_json([
    'ok'      => true,
    'deleted' => $del->rowCount(),
]);
