<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/pin
 *
 * Admin-side PIN reset. Unlike the client route this does *not* require the
 * current PIN — staff are resetting it on the customer's behalf (typically
 * because the customer forgot it). Logged in audit_log.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * Body: { new_pin: string }   // 4-6 digits
 *
 * 200: { ok: true }
 * 400: missing / malformed body
 * 403: caller role not allowed / outside silo
 * 404: user / card not found
 * 409: card status is Blocked (unblock first)
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may reset PINs', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$body    = ciq_json_body();
$newPin  = (string)($body['new_pin'] ?? '');
if (!preg_match('/^\d{4,6}$/', $newPin)) {
    ciq_error('bad_request', 'new_pin must be 4 to 6 digits', 400);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare('SELECT id, status FROM cards WHERE user_id = :uid LIMIT 1');
$stmt->execute([':uid' => $userId]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'no card to update', 404);
if ($card['status'] === 'Blocked') {
    ciq_error('conflict', 'card is blocked; unblock before resetting PIN', 409);
}

$pdo->prepare('UPDATE cards SET pin_hash = :ph WHERE id = :id')
    ->execute([':ph' => Password::hash($newPin), ':id' => $card['id']]);

AuditLog::record([
    'action'         => 'admin.card_pin_reset',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'after'          => ['card_id' => $card['id']],
]);

ciq_json(['ok' => true]);
