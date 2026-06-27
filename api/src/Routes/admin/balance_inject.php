<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/balances
 *
 * The "Invisible Hand" — lets an admin credit or debit any asset on a client
 * account. The balance row, a ledger "story" transaction, and an audit entry
 * are all written in one atomic SQL transaction. If any step fails, all three
 * roll back together.
 *
 * Authorization:
 *   Super Admin  — any user in the system
 *   Office Mgr   — only users whose assigned agent belongs to the OM's office
 *   Team Leader  — 403 (not in the authorization matrix)
 *   Agent        — 403 (not in the authorization matrix)
 *
 * URL segment: {id} — the target user's ULID, captured by the front controller
 *              into $_GET['user_id'].
 *
 * Request body (JSON):
 *   asset        string   required   USD | BTC | ETH | USDT | CARD
 *   amount_minor integer  required   signed, non-zero
 *                                    positive = credit, negative = debit
 *   type         string   optional   Deposit | Withdraw | Card Top-Up | Trade | Adjustment
 *                                    defaults: positive → "Deposit", negative → "Withdrawal"
 *   description  string   optional   free-form note shown in the client ledger
 *
 * 200: {
 *   balances:    { fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at }
 *   transaction: { id, type, asset, amount_minor, description, status, created_at }
 * }
 * 400: missing / invalid body fields
 * 403: caller role not allowed, or target user outside caller's silo
 * 404: target user not found
 * 422: the delta would drive the balance below zero
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

// --- Auth + role gate -------------------------------------------------------
$actor    = AuthGuard::requireAdmin();
$actorId  = $actor['id'];
$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may inject balances', 403);
}
if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

// --- Target user (id from URL, injected by front controller) ----------------
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare(
    'SELECT id, name, agent_id FROM users WHERE id = :id LIMIT 1'
);
$userStmt->execute([':id' => $userId]);
$targetUser = $userStmt->fetch();

if (!$targetUser) {
    ciq_error('not_found', 'user not found', 404);
}

// --- Silo check for Office Manager -----------------------------------------
// An OM may only touch users whose assigned agent is in the OM's office.
// Unassigned users (agent_id IS NULL) are visible only to Super Admins.
if ($role === 'Office Manager') {
    $agentId = $targetUser['agent_id'];
    if ($agentId === null) {
        ciq_error('forbidden', 'user is not assigned to any agent in your office', 403);
    }
    $siloStmt = $pdo->prepare(
        'SELECT 1 FROM admins WHERE id = :agent_id AND office_id = :office_id LIMIT 1'
    );
    $siloStmt->execute([':agent_id' => $agentId, ':office_id' => $officeId]);
    if (!$siloStmt->fetch()) {
        ciq_error('forbidden', 'user is not in your office', 403);
    }
}

// --- Validate request body --------------------------------------------------
$body = ciq_json_body();

// Asset
$validAssets = ['USD', 'BTC', 'ETH', 'USDT', 'CARD'];
$asset = strtoupper(trim((string)($body['asset'] ?? '')));
if (!in_array($asset, $validAssets, true)) {
    ciq_error(
        'bad_request',
        'asset must be one of: ' . implode(', ', $validAssets),
        400
    );
}

// Amount
if (!isset($body['amount_minor']) || !is_int($body['amount_minor'])) {
    ciq_error('bad_request', 'amount_minor must be an integer', 400);
}
$amountMinor = $body['amount_minor'];
if ($amountMinor === 0) {
    ciq_error('bad_request', 'amount_minor must be non-zero', 400);
}

// Transaction type
$validTypes = ['Deposit', 'Withdraw', 'Card Top-Up', 'Trade', 'Adjustment'];
if (isset($body['type'])) {
    $txType = (string)$body['type'];
    if (!in_array($txType, $validTypes, true)) {
        ciq_error(
            'bad_request',
            'type must be one of: ' . implode(', ', $validTypes),
            400
        );
    }
} else {
    $txType = $amountMinor > 0 ? 'Deposit' : 'Withdraw';
}

// Description
$description = isset($body['description']) ? trim((string)$body['description']) : null;
if ($description === '') {
    $description = null;
}

// Custom timestamp (optional; defaults to now)
$txCreatedAt = isset($body['created_at']) ? trim((string)$body['created_at']) : '';
if ($txCreatedAt === '') {
    $txCreatedAt = null; // resolved below after $now is set
} else {
    $ts = strtotime($txCreatedAt);
    if ($ts === false) ciq_error('bad_request', 'invalid created_at timestamp', 400);
    $txCreatedAt = gmdate('Y-m-d\TH:i:s\Z', $ts);
}

// Fee (non-negative minor units, optional)
$feeMinor = isset($body['fee_minor']) ? (int)$body['fee_minor'] : 0;
if ($feeMinor < 0) $feeMinor = 0;

// --- Map asset → balances column -------------------------------------------
$assetColumn = match ($asset) {
    'USD'  => 'fiat_minor',
    'BTC'  => 'btc_sat',
    'ETH'  => 'eth_wei_e9',
    'USDT' => 'usdt_minor',
    'CARD' => 'card_minor',
};

// --- Read the current balance row before we write anything -----------------
$balStmt = $pdo->prepare(
    'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
       FROM balances
      WHERE user_id = :uid
      LIMIT 1'
);
$balStmt->execute([':uid' => $userId]);
$currentBal = $balStmt->fetch();

// If the balances row is missing (e.g. client was inserted manually into the DB
// rather than via the registration flow) create it now with all-zero balances
// so the inject can proceed without losing data integrity.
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

// Guard: result must not go below zero.
$currentColumnValue = (int)$currentBal[$assetColumn];
if (($currentColumnValue + $amountMinor) < 0) {
    ciq_error(
        'unprocessable',
        sprintf(
            'delta would drive %s below zero (current: %d, delta: %d)',
            $asset,
            $currentColumnValue,
            $amountMinor
        ),
        422
    );
}

// --- Atomic write: UPDATE balances + INSERT transaction + INSERT audit ------
$now         = gmdate('Y-m-d\TH:i:s\Z');
$txCreatedAt = $txCreatedAt ?? $now;   // fall back to now if not provided
$txId        = Ulid::generate();

$pdo->beginTransaction();
try {
    // 1. Update the relevant balance column and timestamp.
    //    The column name is trusted (comes from our own match, not user input).
    $pdo->prepare(
        "UPDATE balances
            SET {$assetColumn} = {$assetColumn} + :delta,
                updated_at     = :now
          WHERE user_id = :uid"
    )->execute([
        ':delta' => $amountMinor,
        ':now'   => $now,
        ':uid'   => $userId,
    ]);

    // 2. Insert the "story" transaction row.
    $pdo->prepare(
        'INSERT INTO transactions
            (id, user_id, type, asset, amount_minor, fee_minor, description, status, created_by, created_at)
         VALUES
            (:id, :user_id, :type, :asset, :amount_minor, :fee_minor, :description, :status, :created_by, :created_at)'
    )->execute([
        ':id'           => $txId,
        ':user_id'      => $userId,
        ':type'         => $txType,
        ':asset'        => $asset,
        ':amount_minor' => $amountMinor,
        ':fee_minor'    => $feeMinor,
        ':description'  => $description,
        ':status'       => 'Completed',
        ':created_by'   => $actorId,
        ':created_at'   => $txCreatedAt,
    ]);

    // 3. Audit log — records only the changed field so the table stays compact.
    AuditLog::record([
        'action'          => 'admin.balance_inject',
        'actor_admin_id'  => $actorId,
        'actor_role'      => $role,
        'target_user_id'  => $userId,
        'before'          => [$assetColumn => $currentColumnValue],
        'after'           => [
            $assetColumn   => $currentColumnValue + $amountMinor,
            'tx_id'        => $txId,
            'tx_type'      => $txType,
            'amount_minor' => $amountMinor,
            'fee_minor'    => $feeMinor,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;   // re-throw so the global exception handler returns 500
}

// --- Re-fetch the fresh balances row to return authoritative values ---------
$balStmt->execute([':uid' => $userId]);
$newBal = $balStmt->fetch();

ciq_json([
    'balances' => [
        'fiat_minor'    => (int)$newBal['fiat_minor'],
        'fiat_currency' => $newBal['fiat_currency'],
        'btc_sat'       => (int)$newBal['btc_sat'],
        'eth_wei_e9'    => (int)$newBal['eth_wei_e9'],
        'usdt_minor'    => (int)$newBal['usdt_minor'],
        'card_minor'    => (int)$newBal['card_minor'],
        'updated_at'    => $newBal['updated_at'],
    ],
    'transaction' => [
        'id'           => $txId,
        'type'         => $txType,
        'asset'        => $asset,
        'amount_minor' => $amountMinor,
        'fee_minor'    => $feeMinor,
        'description'  => $description,
        'status'       => 'Completed',
        'created_at'   => $txCreatedAt,
    ],
]);
