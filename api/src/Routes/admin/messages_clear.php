<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/messages?user_id={id}
 *
 * Hard-deletes every message in a single client thread. Mirrors the same
 * "no trace, both sides" semantics as message_delete.php — once cleared
 * the client's polling no longer returns any rows for this thread.
 *
 * Access: admin must be allowed to see the target user (silo check).
 *
 * 200: { ok: true, deleted: <int> }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user_id query param is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo = Db::pdo();
$del = $pdo->prepare('DELETE FROM messages WHERE user_id = :uid');
$del->execute([':uid' => $userId]);

ciq_json([
    'ok'      => true,
    'deleted' => $del->rowCount(),
]);
