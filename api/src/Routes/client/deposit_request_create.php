<?php
declare(strict_types=1);

/**
 * POST /api/client/deposit-requests
 *
 * Client declares they have sent funds to a provisioned crypto address.
 * Creates a Pending deposit_request row and fans out an admin notification
 * so Super Admins can review and credit the balance.
 *
 * Body (JSON):
 *   asset    string  required  BTC | ETH | USDT | USD
 *   amount   float   required  > 0 (display units, e.g. 0.5 for 0.5 BTC)
 *   address  string  required  destination address (1..200 chars)
 *   network  string  optional  e.g. ERC20, TRC20, BEP20 (max 40)
 *
 * 201: { deposit_request: { id, asset, amount_display, address, network, status, created_at } }
 * 400: invalid body
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\AdminNotify;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

$validAssets = ['BTC', 'ETH', 'USDT', 'USD'];
$asset = strtoupper(trim((string)($body['asset'] ?? '')));
if (!in_array($asset, $validAssets, true)) {
    ciq_error('bad_request', 'asset must be one of: ' . implode(', ', $validAssets), 400);
}

$amount = isset($body['amount']) ? (float)$body['amount'] : 0;
if ($amount <= 0) {
    ciq_error('bad_request', 'amount must be greater than 0', 400);
}

$address = trim((string)($body['address'] ?? ''));
if ($address === '' || mb_strlen($address) > 200) {
    ciq_error('bad_request', 'address is required (1..200 chars)', 400);
}

$network = trim((string)($body['network'] ?? ''));
if ($network === '') $network = null;
if ($network !== null && mb_strlen($network) > 40) {
    ciq_error('bad_request', 'network exceeds 40 characters', 400);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$id  = Ulid::generate();

Db::pdo()->prepare(
    "INSERT INTO deposit_requests
         (id, user_id, asset, amount_display, address, network, status, created_at, updated_at)
     VALUES
         (:id, :uid, :asset, :amt, :addr, :net, 'Pending', :now, :now)"
)->execute([
    ':id'   => $id,
    ':uid'  => $user['id'],
    ':asset' => $asset,
    ':amt'  => $amount,
    ':addr' => $address,
    ':net'  => $network,
    ':now'  => $now,
]);

AuditLog::record([
    'action'         => 'client.deposit_request',
    'target_user_id' => $user['id'],
    'after'          => [
        'deposit_request_id' => $id,
        'asset'              => $asset,
        'amount'             => $amount,
        'address'            => $address,
    ],
]);

AdminNotify::emitForUser(
    $user['id'],
    'deposit',
    "New deposit request from {$user['name']}",
    number_format($amount, 8, '.', '') + 0 . " {$asset} → {$address}" . ($network ? " [{$network}]" : ''),
    'deposit_request',
    $id
);

ciq_json([
    'deposit_request' => [
        'id'             => $id,
        'asset'          => $asset,
        'amount_display' => $amount,
        'address'        => $address,
        'network'        => $network,
        'status'         => 'Pending',
        'created_at'     => $now,
        'updated_at'     => $now,
    ],
], 201);
