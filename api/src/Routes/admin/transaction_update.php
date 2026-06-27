<?php
declare(strict_types=1);

/**
 * PATCH /api/admin/transactions/{id}
 *
 * Full-field transaction editor. Any subset of the editable fields may be
 * sent; only the keys that are present in the request body are mutated.
 *
 * Request body (JSON, all optional):
 *   type                   string   free-form label (Deposit, Withdrawal, …)
 *   asset                  string   uppercase ticker (USD, BTC, ETH, USDT, CARD, …)
 *   amount_minor           int      signed minor units (non-zero)
 *   fee_minor              int      non-negative
 *   description            string|null
 *   status                 string   Pending|Completed|Failed|Reversed
 *   created_at             string   ISO-8601 timestamp
 *   affect_balance_delta   int      signed minor-unit delta to apply to the
 *                                   client's balance atomically (optional).
 *                                   Only valid for USD/BTC/ETH/USDT/CARD.
 *   affect_balance_currency string  which asset column to credit/debit.
 *                                   Defaults to the transaction's own asset.
 *
 * 200: { transaction: { … }, balances?: { … } }
 * 400: bad request body
 * 403: caller role not allowed, or owning user outside caller's silo
 * 404: transaction / balances row not found
 * 422: balance delta would drive a column below zero
 *
 * Authorization:
 *   Super Admin    — any transaction
 *   Office Manager — only transactions of users in their silo
 *   Team Leader / Agent — 403
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor   = AuthGuard::requireAdmin();
$actorId = $actor['id'];
$role    = $actor['role'];

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may update transactions', 403);
}

$txId = trim((string)($_GET['transaction_id'] ?? ''));
if ($txId === '') ciq_error('bad_request', 'transaction id is required', 400);

$body = ciq_json_body();
$pdo  = Db::pdo();

// ── Fetch existing row ──────────────────────────────────────────────────────
$fetchStmt = $pdo->prepare(
    'SELECT id, user_id, type, asset, amount_minor, fee_minor,
            description, status, hidden, display_order, created_by, created_at
       FROM transactions
      WHERE id = :id
      LIMIT 1'
);
$fetchStmt->execute([':id' => $txId]);
$tx = $fetchStmt->fetch();
if (!$tx) ciq_error('not_found', 'transaction not found', 404);

// Silo check
$owner = UserAcl::fetchVisibleUser($actor, (string)$tx['user_id']);
if (!$owner) ciq_error('forbidden', 'transaction belongs to a user outside your silo', 403);

// ── Build SET clauses (only keys present in body) ───────────────────────────
$updates = [];
$params  = [':id' => $txId];
$before  = [];
$after   = [];

if (array_key_exists('type', $body)) {
    $newType = trim((string)$body['type']);
    if ($newType === '')          ciq_error('bad_request', 'type cannot be empty', 400);
    if (strlen($newType) > 64)    ciq_error('bad_request', 'type too long (max 64)', 400);
    $updates[] = 'type = :type';
    $params[':type'] = $newType;
    $before['type'] = $tx['type'];
    $after['type']  = $newType;
}

if (array_key_exists('asset', $body)) {
    $newAsset = strtoupper(trim((string)$body['asset']));
    if ($newAsset === '')         ciq_error('bad_request', 'asset cannot be empty', 400);
    if (strlen($newAsset) > 16)   ciq_error('bad_request', 'asset too long (max 16)', 400);
    $updates[] = 'asset = :asset';
    $params[':asset'] = $newAsset;
    $before['asset'] = $tx['asset'];
    $after['asset']  = $newAsset;
}

if (array_key_exists('amount_minor', $body)) {
    $newAmt = (int)$body['amount_minor'];
    if ($newAmt === 0)            ciq_error('bad_request', 'amount_minor must be non-zero', 400);
    $updates[] = 'amount_minor = :amount_minor';
    $params[':amount_minor'] = $newAmt;
    $before['amount_minor'] = (int)$tx['amount_minor'];
    $after['amount_minor']  = $newAmt;
}

if (array_key_exists('fee_minor', $body)) {
    $newFee = max(0, (int)$body['fee_minor']);
    $updates[] = 'fee_minor = :fee_minor';
    $params[':fee_minor'] = $newFee;
    $before['fee_minor'] = (int)($tx['fee_minor'] ?? 0);
    $after['fee_minor']  = $newFee;
}

if (array_key_exists('description', $body)) {
    $newDesc = ($body['description'] !== null)
        ? trim((string)$body['description'])
        : null;
    if ($newDesc === '') $newDesc = null;
    if ($newDesc !== null && strlen($newDesc) > 500)
        ciq_error('bad_request', 'description too long (max 500)', 400);
    $updates[] = 'description = :description';
    $params[':description'] = $newDesc;
    $before['description'] = $tx['description'];
    $after['description']  = $newDesc;
}

if (array_key_exists('status', $body)) {
    $newStatus      = trim((string)$body['status']);
    $validStatuses  = ['Pending', 'Completed', 'Failed', 'Reversed'];
    if (!in_array($newStatus, $validStatuses, true))
        ciq_error('bad_request', 'invalid status; must be one of ' . implode(', ', $validStatuses), 400);
    $updates[] = 'status = :status';
    $params[':status'] = $newStatus;
    $before['status'] = $tx['status'];
    $after['status']  = $newStatus;
}

if (array_key_exists('hidden', $body)) {
    $newHidden = $body['hidden'] ? 1 : 0;
    $updates[] = 'hidden = :hidden';
    $params[':hidden'] = $newHidden;
    $before['hidden'] = (int)($tx['hidden'] ?? 0);
    $after['hidden']  = $newHidden;
}

if (array_key_exists('display_order', $body)) {
    $newOrder = $body['display_order'] === null ? null : (int)$body['display_order'];
    $updates[] = 'display_order = :display_order';
    $params[':display_order'] = $newOrder;
    $before['display_order'] = $tx['display_order'] ?? null;
    $after['display_order']  = $newOrder;
}

if (array_key_exists('created_at', $body)) {
    $rawTs = trim((string)$body['created_at']);
    $ts    = strtotime($rawTs);
    if ($ts === false) ciq_error('bad_request', 'invalid created_at timestamp', 400);
    $newCreatedAt = gmdate('Y-m-d\TH:i:s\Z', $ts);
    $updates[] = 'created_at = :created_at';
    $params[':created_at'] = $newCreatedAt;
    $before['created_at'] = $tx['created_at'];
    $after['created_at']  = $newCreatedAt;
}

// ── Balance delta ───────────────────────────────────────────────────────────
$balanceColumns = [
    'USD'  => 'fiat_minor',
    'BTC'  => 'btc_sat',
    'ETH'  => 'eth_wei_e9',
    'USDT' => 'usdt_minor',
    'CARD' => 'card_minor',
];

$balanceDelta    = isset($body['affect_balance_delta']) ? (int)$body['affect_balance_delta'] : 0;
$balanceCurrency = isset($body['affect_balance_currency'])
    ? strtoupper(trim((string)$body['affect_balance_currency']))
    : strtoupper(trim((string)$tx['asset']));

$doBalance = ($balanceDelta !== 0) && array_key_exists($balanceCurrency, $balanceColumns);

if ($balanceDelta !== 0 && !$doBalance) {
    ciq_error('bad_request',
        'affect_balance_delta is only supported for: ' . implode(', ', array_keys($balanceColumns)), 400);
}

$currentBal  = null;
$assetCol    = null;
$currentColV = 0;

if ($doBalance) {
    $balStmt = $pdo->prepare(
        'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
           FROM balances
          WHERE user_id = :uid
          LIMIT 1'
    );
    $balStmt->execute([':uid' => $tx['user_id']]);
    $currentBal = $balStmt->fetch();
    if (!$currentBal) ciq_error('not_found', 'no balances row found for this user', 404);

    $assetCol    = $balanceColumns[$balanceCurrency];
    $currentColV = (int)$currentBal[$assetCol];

    if (($currentColV + $balanceDelta) < 0) {
        ciq_error('unprocessable', sprintf(
            'delta would drive %s below zero (current: %d, delta: %d)',
            $balanceCurrency, $currentColV, $balanceDelta
        ), 422);
    }
}

// No-op guard
if (empty($updates) && !$doBalance) {
    $fetchStmt->execute([':id' => $txId]);
    $row = $fetchStmt->fetch();
    ciq_json(['transaction' => _tx_row($row, $owner)]);
    return;
}

// ── Atomic write ────────────────────────────────────────────────────────────
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    if (!empty($updates)) {
        $sql = 'UPDATE transactions SET ' . implode(', ', $updates) . ' WHERE id = :id';
        $pdo->prepare($sql)->execute($params);
    }

    if ($doBalance) {
        $pdo->prepare(
            "UPDATE balances
                SET {$assetCol} = {$assetCol} + :delta,
                    updated_at  = :now
              WHERE user_id = :uid"
        )->execute([':delta' => $balanceDelta, ':now' => $now, ':uid' => $tx['user_id']]);

        $before['balance_col']   = $assetCol;
        $before['balance_value'] = $currentColV;
        $after['balance_col']    = $assetCol;
        $after['balance_value']  = $currentColV + $balanceDelta;
        $after['balance_delta']  = $balanceDelta;
    }

    AuditLog::record([
        'action'         => 'admin.transaction_edit',
        'actor_admin_id' => $actorId,
        'actor_role'     => $role,
        'target_user_id' => (string)$tx['user_id'],
        'before'         => $before,
        'after'          => array_merge($after, ['tx_id' => $txId]),
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// ── Return updated row (+ fresh balances if touched) ───────────────────────
$fetchStmt->execute([':id' => $txId]);
$updated = $fetchStmt->fetch();

$response = ['transaction' => _tx_row($updated, $owner)];

if ($doBalance) {
    $balStmt->execute([':uid' => $tx['user_id']]);
    $newBal = $balStmt->fetch();
    $response['balances'] = [
        'fiat_minor'    => (int)$newBal['fiat_minor'],
        'fiat_currency' => $newBal['fiat_currency'],
        'btc_sat'       => (int)$newBal['btc_sat'],
        'eth_wei_e9'    => (int)$newBal['eth_wei_e9'],
        'usdt_minor'    => (int)$newBal['usdt_minor'],
        'card_minor'    => (int)$newBal['card_minor'],
        'updated_at'    => $newBal['updated_at'],
    ];
}

ciq_json($response);

// ── Shape helper ────────────────────────────────────────────────────────────
function _tx_row(array $row, array $owner): array {
    return [
        'id'            => $row['id'],
        'user_id'       => $row['user_id'],
        'user_name'     => $owner['name']  ?? null,
        'user_email'    => $owner['email'] ?? null,
        'type'          => $row['type'],
        'asset'         => $row['asset'],
        'amount_minor'  => (int)$row['amount_minor'],
        'fee_minor'     => (int)($row['fee_minor'] ?? 0),
        'description'   => $row['description'],
        'status'        => $row['status'],
        'hidden'        => (int)($row['hidden'] ?? 0),
        'display_order' => isset($row['display_order']) ? (int)$row['display_order'] : null,
        'created_by'    => $row['created_by'],
        'created_at'    => $row['created_at'],
    ];
}
