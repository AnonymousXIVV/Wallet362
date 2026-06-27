<?php
declare(strict_types=1);

/**
 * POST /api/client/withdrawals/{id}/cancel
 *
 * Cancels a Pending withdrawal request that the client created. The held
 * balance is credited back and the holding transactions row is flipped to
 * Reversed atomically. Already-decided requests (Approved / Rejected) and
 * already-cancelled ones are 409.
 *
 * 200: { ok: true, withdrawal: {...}, balances: {...} }
 * 404: no such withdrawal for this user
 * 409: withdrawal is not Pending
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\Pricing;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$wid  = trim((string)($_GET['withdrawal_id'] ?? ''));
if ($wid === '') {
    ciq_error('bad_request', 'withdrawal id is required', 400);
}

$pdo = Db::pdo();
$pdo->beginTransaction();
try {
    $wStmt = $pdo->prepare(
        'SELECT id, user_id, asset, amount_minor, status, hold_tx_id, created_at
           FROM withdrawals
          WHERE id = :id AND user_id = :uid
          LIMIT 1'
    );
    $wStmt->execute([':id' => $wid, ':uid' => $user['id']]);
    $w = $wStmt->fetch();
    if (!$w) {
        $pdo->rollBack();
        ciq_error('not_found', 'withdrawal not found', 404);
    }
    if ($w['status'] !== 'Pending') {
        $pdo->rollBack();
        ciq_error('conflict', 'only Pending withdrawals can be cancelled (current: ' . $w['status'] . ')', 409);
    }

    $now    = gmdate('Y-m-d\TH:i:s\Z');
    $column = Pricing::balanceColumn($w['asset']);
    $amount = (int)$w['amount_minor'];

    // Credit the held balance back.
    $pdo->prepare(
        "UPDATE balances SET $column = $column + :delta, updated_at = :now WHERE user_id = :uid"
    )->execute([':delta' => $amount, ':now' => $now, ':uid' => $user['id']]);

    // Flip the holding transaction to Reversed (preserves the row for the ledger).
    if (!empty($w['hold_tx_id'])) {
        $pdo->prepare(
            "UPDATE transactions SET status = 'Reversed' WHERE id = :id AND user_id = :uid"
        )->execute([':id' => $w['hold_tx_id'], ':uid' => $user['id']]);
    }

    $pdo->prepare(
        "UPDATE withdrawals
            SET status = 'Cancelled', updated_at = :now
          WHERE id = :id"
    )->execute([':now' => $now, ':id' => $wid]);

    AuditLog::record([
        'action'         => 'client.withdrawal_cancel',
        'target_user_id' => $user['id'],
        'before'         => ['status' => 'Pending'],
        'after'          => ['status' => 'Cancelled', 'withdrawal_id' => $wid],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

// Re-fetch fresh state for the response.
$wStmt->execute([':id' => $wid, ':uid' => $user['id']]);
$updatedW = $wStmt->fetch();
$updatedW['amount_minor'] = (int)$updatedW['amount_minor'];

$balStmt = $pdo->prepare(
    'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
       FROM balances WHERE user_id = :uid'
);
$balStmt->execute([':uid' => $user['id']]);
$newBal = $balStmt->fetch();

ciq_json([
    'ok'         => true,
    'withdrawal' => $updatedW,
    'balances'   => [
        'fiat_minor'    => (int)$newBal['fiat_minor'],
        'fiat_currency' => $newBal['fiat_currency'],
        'btc_sat'       => (int)$newBal['btc_sat'],
        'eth_wei_e9'    => (int)$newBal['eth_wei_e9'],
        'usdt_minor'    => (int)$newBal['usdt_minor'],
        'card_minor'    => (int)$newBal['card_minor'],
        'updated_at'    => $newBal['updated_at'],
    ],
]);
