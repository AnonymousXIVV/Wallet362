<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/limits
 *
 * Admin-side override of the customer's card spending limits. Body matches
 * the client route's shape; missing keys keep their previous value.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * 200: { ok: true, limits: { ... merged ... } }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may change card limits', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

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
    'SELECT id, status, limits_json FROM cards WHERE user_id = :uid LIMIT 1'
);
$stmt->execute([':uid' => $userId]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'no card to update', 404);
if ($card['status'] === 'Blocked') {
    ciq_error('conflict', 'card is blocked; unblock first', 409);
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
    'action'         => 'admin.card_limits_set',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'before'         => ['limits' => $current],
    'after'          => ['card_id' => $card['id'], 'limits' => $merged],
]);

ciq_json(['ok' => true, 'limits' => $merged]);
