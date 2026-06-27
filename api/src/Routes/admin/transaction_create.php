<?php
declare(strict_types=1);

/**
 * POST /api/admin/transactions
 *
 * Manually insert a transaction row on behalf of an admin.
 *
 * When `affect_balance` is true the endpoint also atomically updates the
 * client's balance (same logic as balance_inject.php) so the two concerns
 * can be handled in a single round-trip from the admin UI.
 *
 * Authorization:
 *   Super Admin    — any user
 *   Office Manager — only users in their silo
 *   Team Leader / Agent — 403
 *
 * Request body (JSON):
 *   user_id         string   required
 *   type            string   required   free-form label (Deposit, Withdrawal, Refund …)
 *   asset           string   required   uppercase ticker (USD, BTC, ETH, USDT, CARD, …)
 *   amount_minor    integer  required   signed; positive = credit, negative = debit
 *   fee_minor       integer  optional   non-negative; default 0
 *   description     string   optional
 *   status          string   optional   Pending|Completed|Failed|Reversed (default Completed)
 *   created_at      string   optional   ISO timestamp; defaults to now (UTC)
 *   affect_balance  bool     optional   default false
 *                                       When true, the matching balance column is
 *                                       updated atomically (only valid for
 *                                       USD / BTC / ETH / USDT / CARD).
 *
 * 200: { transaction: { ... }, balances?: { ... } }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$actor   = AuthGuard::requireAdmin();
$actorId = $actor['id'];
$role    = $actor['role'];

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may create transactions', 403);
}

$body = ciq_json_body();

// --- Target user ------------------------------------------------------------
$userId = trim((string)($body['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user_id is required', 400);

$targetUser = UserAcl::fetchVisibleUser($actor, $userId);
if (!$targetUser) ciq_error('not_found', 'user not found or outside your silo', 404);

// --- Type -------------------------------------------------------------------
$type = trim((string)($body['type'] ?? ''));
if ($type === '') ciq_error('bad_request', 'type is required', 400);
if (strlen($type) > 64) ciq_error('bad_request', 'type too long', 400);

// --- Asset ------------------------------------------------------------------
$asset = strtoupper(trim((string)($body['asset'] ?? '')));
if ($asset === '') ciq_error('bad_request', 'asset is required', 400);
if (strlen($asset) > 16) ciq_error('bad_request', 'asset too long', 400);

// --- Amount -----------------------------------------------------------------
if (!array_key_exists('amount_minor', $body)) {
    ciq_error('bad_request', 'amount_minor is required', 400);
}
$amountMinor = (int)$body['amount_minor'];
if ($amountMinor === 0) ciq_error('bad_request', 'amount_minor must be non-zero', 400);

// --- Fee --------------------------------------------------------------------
$feeMinor = isset($body['fee_minor']) ? (int)$body['fee_minor'] : 0;
if ($feeMinor < 0) $feeMinor = 0;

// --- Description ------------------------------------------------------------
$description = isset($body['description']) ? trim((string)$body['description']) : null;
if ($description === '') $description = null;
if ($description !== null && strlen($description) > 500) {
    ciq_error('bad_request', 'description too long', 400);
}

// --- Status -----------------------------------------------------------------
$status      = isset($body['status']) ? trim((string)$body['status']) : 'Completed';
$validStatus = ['Pending', 'Completed', 'Failed', 'Reversed'];
if (!in_array($status, $validStatus, true)) {
    ciq_error('bad_request', 'invalid status value', 400);
}

// --- Timestamp --------------------------------------------------------------
$createdAt = isset($body['created_at']) ? trim((string)$body['created_at']) : '';
if ($createdAt === '') {
    $createdAt = gmdate('Y-m-d\TH:i:s\Z');
} else {
    $ts = strtotime($createdAt);
    if ($ts === false) ciq_error('bad_request', 'invalid created_at timestamp', 400);
    $createdAt = gmdate('Y-m-d\TH:i:s\Z', $ts);
}

// --- Affect balance ---------------------------------------------------------
$affectBalance = !empty($body['affect_balance']);

$balanceAssets = ['USD' => 'fiat_minor', 'BTC' => 'btc_sat',
                  'ETH' => 'eth_wei_e9', 'USDT' => 'usdt_minor', 'CARD' => 'card_minor'];

if ($affectBalance && !array_key_exists($asset, $balanceAssets)) {
    ciq_error(
        'bad_request',
        "affect_balance is only supported for: " . implode(', ', array_keys($balanceAssets)),
        400
    );
}

$pdo = Db::pdo();

// When affecting the balance we need the current balance row.
$currentBal      = null;
$currentColValue = 0;
$assetColumn     = $affectBalance ? $balanceAssets[$asset] : null;

if ($affectBalance) {
    $balStmt = $pdo->prepare(
        'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
           FROM balances
          WHERE user_id = :uid
          LIMIT 1'
    );
    $balStmt->execute([':uid' => $userId]);
    $currentBal = $balStmt->fetch();

    // Auto-create the balances row if the client was inserted manually into
    // the DB rather than via the normal registration flow.
    if (!$currentBal) {
        $pdo->prepare(
            "INSERT OR IGNORE INTO balances
                 (user_id, fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
             VALUES
                 (:uid, 0, 'USD', 0, 0, 0, 0, :now)"
        )->execute([':uid' => $userId, ':now' => gmdate('Y-m-d\TH:i:s\Z')]);

        $balStmt->execute([':uid' => $userId]);
        $currentBal = $balStmt->fetch();

        if (!$currentBal) {
            ciq_error('internal', 'failed to initialise balances row for this user', 500);
        }
    }

    $currentColValue = (int)$currentBal[$assetColumn];
    if (($currentColValue + $amountMinor) < 0) {
        ciq_error(
            'unprocessable',
            sprintf(
                'delta would drive %s below zero (current: %d, delta: %d)',
                $asset, $currentColValue, $amountMinor
            ),
            422
        );
    }
}

$txId = Ulid::generate();
$now  = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Optionally update the balance.
    if ($affectBalance) {
        $pdo->prepare(
            "UPDATE balances
                SET {$assetColumn} = {$assetColumn} + :delta,
                    updated_at     = :now
              WHERE user_id = :uid"
        )->execute([':delta' => $amountMinor, ':now' => $now, ':uid' => $userId]);
    }

    // Insert the transaction row.
    $pdo->prepare(
        'INSERT INTO transactions
            (id, user_id, type, asset, amount_minor, fee_minor, description, status, created_by, created_at)
         VALUES
            (:id, :uid, :type, :asset, :amount_minor, :fee_minor, :desc, :status, :by, :at)'
    )->execute([
        ':id'           => $txId,
        ':uid'          => $userId,
        ':type'         => $type,
        ':asset'        => $asset,
        ':amount_minor' => $amountMinor,
        ':fee_minor'    => $feeMinor,
        ':desc'         => $description,
        ':status'       => $status,
        ':by'           => $actorId,
        ':at'           => $createdAt,
    ]);

    $auditAfter = [
        'tx_id'          => $txId,
        'tx_type'        => $type,
        'asset'          => $asset,
        'amount_minor'   => $amountMinor,
        'fee_minor'      => $feeMinor,
        'status'         => $status,
        'affect_balance' => $affectBalance,
    ];
    if ($affectBalance) {
        $auditAfter[$assetColumn] = $currentColValue + $amountMinor;
    }

    AuditLog::record([
        'action'         => 'admin.transaction_create',
        'actor_admin_id' => $actorId,
        'actor_role'     => $role,
        'target_user_id' => $userId,
        'before'         => $affectBalance ? [$assetColumn => $currentColValue] : [],
        'after'          => $auditAfter,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

$response = [
    'transaction' => [
        'id'           => $txId,
        'user_id'      => $userId,
        'user_name'    => $targetUser['name']  ?? null,
        'user_email'   => $targetUser['email'] ?? null,
        'type'         => $type,
        'asset'        => $asset,
        'amount_minor' => $amountMinor,
        'fee_minor'    => $feeMinor,
        'description'  => $description,
        'status'       => $status,
        'created_by'   => $actorId,
        'created_at'   => $createdAt,
    ],
];

// Return fresh balances when balance was touched.
if ($affectBalance) {
    $balStmt->execute([':uid' => $userId]);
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
