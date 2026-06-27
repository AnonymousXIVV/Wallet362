<?php
declare(strict_types=1);

/**
 * POST /api/client/withdraw-pin
 *
 * Sets (or rotates) the dedicated withdrawal PIN. Distinct from the card
 * PIN so a customer can hand the card to a partner without enabling them
 * to drain the wallet.
 *
 * Body:
 *   pin              required  4..6 digits
 *   current_pin      required if a PIN is already set on the account
 *
 * 200: { ok: true }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\RateLimit;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$user = AuthGuard::requireClient();

RateLimit::check('client.withdraw_pin_set', 10, 600, "user:{$user['id']}");

$body = ciq_json_body();
$pin  = (string)($body['pin'] ?? '');
if (!preg_match('/^\d{4,6}$/', $pin)) {
    ciq_error('bad_request', 'pin must be 4 to 6 digits', 400);
}

$pdo  = Db::pdo();
$cur  = $pdo->prepare('SELECT withdraw_pin_hash FROM users WHERE id = :id LIMIT 1');
$cur->execute([':id' => $user['id']]);
$existing = $cur->fetchColumn();

if ($existing) {
    $currentPin = (string)($body['current_pin'] ?? '');
    if ($currentPin === '' || !Password::verify($currentPin, (string)$existing)) {
        ciq_error('invalid_pin', 'current PIN is required and must match', 401);
    }
    if ($currentPin === $pin) {
        ciq_error('bad_request', 'new PIN must differ from current PIN', 400);
    }
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->prepare(
    'UPDATE users SET withdraw_pin_hash = :h, updated_at = :now WHERE id = :id'
)->execute([':h' => Password::hash($pin), ':now' => $now, ':id' => $user['id']]);

AuditLog::record([
    'action'         => 'client.withdraw_pin_set',
    'target_user_id' => $user['id'],
    'after'          => ['rotated' => (bool)$existing],
]);

ciq_json(['ok' => true]);
