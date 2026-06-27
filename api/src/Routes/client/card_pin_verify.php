<?php
declare(strict_types=1);

/**
 * POST /api/client/cards/{id}/pin/verify
 *
 * Constant-time PIN check used as a soft second-factor before sensitive
 * client actions (reveal-card, large withdrawal). Per-user rate-limited so
 * an attacker can't iterate the 4-6 digit space against a leaked card id.
 *
 * Body: { pin: "1234" }
 *
 * 200: { ok: true }
 * 400: missing pin
 * 401: wrong pin (constant-time)
 * 404: card doesn't exist for this user
 * 409: card status is not Active
 * 429: too many failed attempts
 */

use CIQ\Db;
use CIQ\Lib\RateLimit;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$user   = AuthGuard::requireClient();
$cardId = (string)($_GET['card_id'] ?? '');
if ($cardId === '') ciq_error('bad_request', 'card id is required', 400);

// Per-user PIN throttle. 10 attempts / 5 min covers normal mistypes while
// stopping iteration of the 4-6 digit space.
RateLimit::check('client.card_pin_verify', 10, 300, "user:{$user['id']}");

$body = ciq_json_body();
$pin  = (string)($body['pin'] ?? '');
if ($pin === '') ciq_error('bad_request', 'pin is required', 400);

$stmt = Db::pdo()->prepare(
    'SELECT id, status, pin_hash FROM cards WHERE id = :id AND user_id = :uid LIMIT 1'
);
$stmt->execute([':id' => $cardId, ':uid' => $user['id']]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'card not found', 404);

if ($card['status'] !== 'Active') {
    ciq_error('conflict', "card is {$card['status']}", 409);
}

if (!Password::verify($pin, (string)$card['pin_hash'])) {
    ciq_error('invalid_pin', 'incorrect PIN', 401);
}

ciq_json(['ok' => true]);
