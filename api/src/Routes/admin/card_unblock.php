<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/unblock
 *
 * Reverses an admin block — Blocked → Active. Frozen / Active are no-op'd
 * with a 409 so the UI can show a useful message rather than silently
 * succeeding on the wrong state.
 *
 * Authorization: Super Admin only (the unblock half is more sensitive than
 * the block half — mirrors the user_block / user_unblock split).
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may unblock cards', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$pdo = Db::pdo();
$cur = $pdo->prepare('SELECT id, status FROM cards WHERE user_id = :uid LIMIT 1');
$cur->execute([':uid' => $userId]);
$card = $cur->fetch();
if (!$card) ciq_error('not_found', 'no card to unblock', 404);

if ($card['status'] !== 'Blocked') {
    ciq_error('conflict', 'card is not blocked', 409);
}

$pdo->prepare('UPDATE cards SET status = "Active" WHERE id = :id')->execute([':id' => $card['id']]);

AuditLog::record([
    'action'         => 'admin.card_unblock',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'before'         => ['status' => 'Blocked'],
    'after'          => ['status' => 'Active'],
]);

ciq_json(['ok' => true, 'status' => 'Active']);
