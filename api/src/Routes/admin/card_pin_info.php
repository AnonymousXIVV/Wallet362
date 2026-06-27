<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/cards/pin-info
 *
 * Returns metadata about the card PIN — *never* the plaintext PIN. PINs are
 * stored as a one-way bcrypt hash (see Password::hash) and cannot be
 * decrypted. Staff who need to give a customer a usable PIN must use the
 * reset endpoint (POST .../cards/pin) which sets a known new value.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * 200: { ok: true, has_pin: bool, can_reveal: false, message: string }
 * 403: caller role not allowed / outside silo
 * 404: user / card not found
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may view PIN info', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$pdo  = Db::pdo();
$stmt = $pdo->prepare('SELECT id, pin_hash FROM cards WHERE user_id = :uid LIMIT 1');
$stmt->execute([':uid' => $userId]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'no card found', 404);

ciq_json([
    'ok'         => true,
    'has_pin'    => !empty($card['pin_hash']),
    'can_reveal' => false,
    'message'    => 'PINs are stored as a one-way hash and cannot be revealed. '
                  . 'Use the reset action to set a new PIN you can share with the customer.',
]);
