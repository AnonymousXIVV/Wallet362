<?php
declare(strict_types=1);

/**
 * POST /api/client/cards/{id}/pin
 *
 * Rotate the card PIN. Requires the current PIN as proof of possession so a
 * stolen JWT alone isn't enough to lock the legitimate user out.
 *
 * Body: { current_pin, new_pin }
 *
 * 200: { ok: true }
 * 400: missing/invalid body, or new_pin doesn't match the 4-6 digit format
 * 401: current_pin wrong
 * 404: card doesn't exist for this user
 * 409: card status is Blocked
 * 429: too many attempts
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\RateLimit;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$user   = AuthGuard::requireClient();
$cardId = (string)($_GET['card_id'] ?? '');
if ($cardId === '') ciq_error('bad_request', 'card id is required', 400);

RateLimit::check('client.card_pin_change', 10, 300, "user:{$user['id']}");

$body    = ciq_json_body();
$current = (string)($body['current_pin'] ?? '');
$next    = (string)($body['new_pin']     ?? '');
if ($current === '' || $next === '') {
    ciq_error('bad_request', 'current_pin and new_pin are required', 400);
}
if (!preg_match('/^\d{4,6}$/', $next)) {
    ciq_error('bad_request', 'new_pin must be 4 to 6 digits', 400);
}
if ($current === $next) {
    ciq_error('bad_request', 'new_pin must differ from current_pin', 400);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, status, pin_hash FROM cards WHERE id = :id AND user_id = :uid LIMIT 1'
);
$stmt->execute([':id' => $cardId, ':uid' => $user['id']]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'card not found', 404);
if ($card['status'] === 'Blocked') {
    ciq_error('conflict', 'card is blocked; PIN cannot be changed', 409);
}

if (!Password::verify($current, (string)$card['pin_hash'])) {
    ciq_error('invalid_pin', 'current PIN is incorrect', 401);
}

$pdo->prepare('UPDATE cards SET pin_hash = :ph WHERE id = :id')
    ->execute([':ph' => Password::hash($next), ':id' => $card['id']]);

AuditLog::record([
    'action'         => 'client.card_pin_change',
    'target_user_id' => $user['id'],
    'after'          => ['card_id' => $card['id']],
]);

ciq_json(['ok' => true]);
