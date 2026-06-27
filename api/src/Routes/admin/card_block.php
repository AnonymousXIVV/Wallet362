<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/block
 *
 * Admin-side hard lock — Active/Frozen → Blocked. Reversible with the
 * unblock endpoint (which restores Active). For permanent kill use revoke.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * 200: { ok: true, status: 'Blocked' }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may block cards', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$body   = ciq_json_body();
$reason = trim((string)($body['reason'] ?? ''));

$pdo = Db::pdo();
$cur = $pdo->prepare('SELECT id, status FROM cards WHERE user_id = :uid LIMIT 1');
$cur->execute([':uid' => $userId]);
$card = $cur->fetch();
if (!$card) ciq_error('not_found', 'no card to block', 404);

if ($card['status'] === 'Blocked') {
    ciq_error('already_blocked', 'card is already blocked', 409);
}

$pdo->prepare('UPDATE cards SET status = "Blocked" WHERE id = :id')->execute([':id' => $card['id']]);

AuditLog::record([
    'action'         => 'admin.card_block',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'before'         => ['status' => $card['status']],
    'after'          => ['status' => 'Blocked', 'reason' => $reason ?: null],
]);

ciq_json(['ok' => true, 'status' => 'Blocked']);
