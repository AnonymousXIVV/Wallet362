<?php
declare(strict_types=1);

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may edit card details', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$body = ciq_json_body();
if (!is_array($body)) ciq_error('bad_request', 'body must be a JSON object', 400);

$pdo = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, status, pan, cvv, expiry_month, expiry_year, pin_hash
       FROM cards WHERE user_id = :uid LIMIT 1'
);
$stmt->execute([':uid' => $userId]);
$card = $stmt->fetch();
if (!$card) ciq_error('not_found', 'no card to update', 404);
if ($card['status'] === 'Blocked') {
    ciq_error('conflict', 'card is blocked; unblock before editing details', 409);
}

$set    = [];
$params = [':id' => $card['id']];
$before = [];
$after  = [];

if (array_key_exists('pan', $body) && $body['pan'] !== null) {
    $pan = preg_replace('/\s+/', '', (string)$body['pan']);
    if (!preg_match('/^\d{12,19}$/', $pan)) {
        ciq_error('bad_request', 'pan must be 12 to 19 digits', 400);
    }
    $set[]            = 'pan = :pan';
    $params[':pan']   = $pan;
    $before['pan']    = $card['pan'] ? '****' . substr((string)$card['pan'], -4) : null;
    $after['pan']     = '****' . substr($pan, -4);
}

if (array_key_exists('cvv', $body) && $body['cvv'] !== null) {
    $cvv = trim((string)$body['cvv']);
    if (!preg_match('/^\d{3,4}$/', $cvv)) {
        ciq_error('bad_request', 'cvv must be 3 or 4 digits', 400);
    }
    $set[]            = 'cvv = :cvv';
    $params[':cvv']   = $cvv;
    $before['cvv']    = $card['cvv'] ? '***' : null;
    $after['cvv']     = '***';
}

$expiryMonth = $card['expiry_month'];
$expiryYear  = $card['expiry_year'];
$expiryTouched = false;
if (array_key_exists('expiry_month', $body) && $body['expiry_month'] !== null) {
    $m = (int)$body['expiry_month'];
    if ($m < 1 || $m > 12) ciq_error('bad_request', 'expiry_month must be 1 to 12', 400);
    $expiryMonth   = $m;
    $expiryTouched = true;
}
if (array_key_exists('expiry_year', $body) && $body['expiry_year'] !== null) {
    $y = (int)$body['expiry_year'];
    if ($y >= 0 && $y <= 99) $y += 2000;
    if ($y < 2024 || $y > 2099) ciq_error('bad_request', 'expiry_year must be a valid 4-digit year >= 2024', 400);
    $expiryYear    = $y;
    $expiryTouched = true;
}
if ($expiryTouched) {
    if ($expiryMonth === null || $expiryYear === null) {
        ciq_error('bad_request', 'expiry requires both month and year', 400);
    }
    $set[]                   = 'expiry_month = :em';
    $set[]                   = 'expiry_year  = :ey';
    $params[':em']           = $expiryMonth;
    $params[':ey']           = $expiryYear;
    $before['expiry']        = ($card['expiry_month'] && $card['expiry_year'])
        ? sprintf('%02d/%02d', (int)$card['expiry_month'], (int)$card['expiry_year'] % 100)
        : null;
    $after['expiry']         = sprintf('%02d/%02d', $expiryMonth, $expiryYear % 100);
}

if (array_key_exists('pin', $body) && $body['pin'] !== null && $body['pin'] !== '') {
    $pin = (string)$body['pin'];
    if (!preg_match('/^\d{4,6}$/', $pin)) {
        ciq_error('bad_request', 'pin must be 4 to 6 digits', 400);
    }
    $set[]               = 'pin_hash = :ph';
    $params[':ph']       = Password::hash($pin);
    $before['pin']       = !empty($card['pin_hash']) ? 'set' : 'unset';
    $after['pin']        = 'set';
}

if (empty($set)) ciq_error('bad_request', 'no editable fields provided', 400);

$pdo->prepare('UPDATE cards SET ' . implode(', ', $set) . ' WHERE id = :id')->execute($params);

AuditLog::record([
    'action'         => 'admin.card_details_update',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'before'         => $before,
    'after'          => array_merge(['card_id' => $card['id']], $after),
]);

$fresh = $pdo->prepare(
    'SELECT id, type, status, issued_at, issued_by, limits_json, pin_hash,
            pan, cvv, expiry_month, expiry_year
       FROM cards WHERE id = :id LIMIT 1'
);
$fresh->execute([':id' => $card['id']]);
$row = $fresh->fetch();

$limits = null;
if (!empty($row['limits_json'])) {
    $decoded = json_decode((string)$row['limits_json'], true);
    if (is_array($decoded)) $limits = $decoded;
}

ciq_json(['ok' => true, 'card' => [
    'id'           => $row['id'],
    'user_id'      => $userId,
    'type'         => $row['type'],
    'status'       => $row['status'],
    'issued_at'    => $row['issued_at'],
    'issued_by'    => $row['issued_by'],
    'limits'       => $limits,
    'has_pin'      => !empty($row['pin_hash']),
    'pan'          => $row['pan'] ?: null,
    'cvv'          => $row['cvv'] ?: null,
    'expiry_month' => $row['expiry_month'] ? (int)$row['expiry_month'] : null,
    'expiry_year'  => $row['expiry_year']  ? (int)$row['expiry_year']  : null,
]]);
