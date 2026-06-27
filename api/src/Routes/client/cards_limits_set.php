<?php
declare(strict_types=1);

/**
 * POST /api/client/cards/{id}/limits
 *
 * Update the per-card spending limits. Body is a JSON object whose keys are
 * the six known limit slots; missing keys keep their previous value.
 *
 * Body (all optional, integers ≥ 0):
 *   {
 *     dailySpending:     int,
 *     monthlySpending:   int,
 *     singleTransaction: int,
 *     atmWithdrawal:     int,
 *     onlinePurchases:   int,
 *     international:     int
 *   }
 *
 * 200: { ok: true, limits: { ... merged ... } }
 * 400: body isn't a JSON object, or contains a non-numeric / negative value
 * 404: card doesn't exist for this user
 * 409: card status is Blocked
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user   = AuthGuard::requireClient();
$cardId = (string)($_GET['card_id'] ?? '');
if ($cardId === '') ciq_error('bad_request', 'card id is required', 400);

$body = ciq_json_body();
if (!is_array($body)) ciq_error('bad_request', 'body must be a JSON object', 400);

$allowed = [
    'dailySpending',
    'monthlySpending',
    'singleTransaction',
    'atmWithdrawal',
    'onlinePurchases',
    'international',
];

$updates = [];
foreach ($allowed as $key) {
    if (!array_key_exists($key, $body)) continue;
    $val = $body[$key];
    if (!is_numeric($val) || (float)$val < 0) {
        ciq_error('bad_request', "{$key} must be a non-negative number", 400);
    }
    $updates[$key] = (int)round((float)$val);
}
if (empty($updates)) ciq_error('bad_request', 'no valid limit fields provided', 400);

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, status, limits_json FROM cards WHERE id = :id AND user_id = :uid LIMIT 1'
);
$stmt->execute([':id' => $cardId, ':uid' => $user['id']]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'card not found', 404);
if ($card['status'] === 'Blocked') {
    ciq_error('conflict', 'card is blocked; limits cannot be changed', 409);
}

$current = [];
if (!empty($card['limits_json'])) {
    $decoded = json_decode((string)$card['limits_json'], true);
    if (is_array($decoded)) $current = $decoded;
}
$merged = array_merge($current, $updates);

$pdo->prepare('UPDATE cards SET limits_json = :j WHERE id = :id')
    ->execute([':j' => json_encode($merged), ':id' => $card['id']]);

AuditLog::record([
    'action'         => 'client.card_limits_set',
    'target_user_id' => $user['id'],
    'before'         => ['limits' => $current],
    'after'          => ['card_id' => $card['id'], 'limits' => $merged],
]);

ciq_json(['ok' => true, 'limits' => $merged]);
