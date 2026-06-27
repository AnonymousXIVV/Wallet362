<?php
declare(strict_types=1);

/**
 * POST /api/admin/deposit-requests/{id}/approve
 *
 * Super Admin approves a Pending deposit request:
 *  1. Converts display amount to minor units.
 *  2. Credits the client balance.
 *  3. Creates a Completed Deposit transaction.
 *  4. Marks the deposit_request as Approved.
 *  5. Sends the client a "Deposit Confirmed" notification.
 *
 * Body (JSON, optional):
 *   note  string  message shown to the client (approval confirmation text)
 *
 * 200: { ok: true, tx_id: string, balances: {...} }
 * 403: non-SA caller
 * 404: request not found
 * 409: request not Pending
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\ClientNotify;
use CIQ\Lib\Pricing;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admins may approve deposit requests', 403);
}

$reqId = trim((string)($_GET['deposit_request_id'] ?? ''));
if ($reqId === '') {
    ciq_error('bad_request', 'deposit_request_id is required', 400);
}

$body = ciq_json_body();
$note = trim((string)($body['note'] ?? ''));
if ($note === '') $note = null;

$pdo = Db::pdo();
$pdo->beginTransaction();

try {
    $drStmt = $pdo->prepare('SELECT * FROM deposit_requests WHERE id = :id LIMIT 1');
    $drStmt->execute([':id' => $reqId]);
    $dr = $drStmt->fetch();

    if (!$dr) {
        $pdo->rollBack();
        ciq_error('not_found', 'deposit request not found', 404);
    }
    if ($dr['status'] !== 'Pending') {
        $pdo->rollBack();
        ciq_error('conflict', 'deposit request is already ' . $dr['status'], 409);
    }

    $now         = gmdate('Y-m-d\TH:i:s\Z');
    $asset       = $dr['asset'];
    $displayAmt  = (float)$dr['amount_display'];
    $column      = Pricing::balanceColumn($asset);

    // Convert display amount → minor units (matches the balance column scale).
    $minorAmt = match ($asset) {
        'BTC'  => (int) round($displayAmt * 1e8),
        'ETH'  => (int) round($displayAmt * 1e9),
        default => (int) round($displayAmt * 100), // USD, USDT, CARD
    };

    // 1. Credit balance.
    $pdo->prepare(
        "UPDATE balances SET {$column} = {$column} + :amt, updated_at = :now WHERE user_id = :uid"
    )->execute([':amt' => $minorAmt, ':now' => $now, ':uid' => $dr['user_id']]);

    // 2. Create Completed Deposit transaction.
    $txId = Ulid::generate();
    $desc = "Deposit {$displayAmt} {$asset}" . ($dr['network'] ? " [{$dr['network']}]" : '');
    $pdo->prepare(
        "INSERT INTO transactions
             (id, user_id, type, asset, amount_minor, description, status, created_by, created_at)
         VALUES
             (:id, :uid, 'Deposit', :asset, :amt, :desc, 'Completed', :admin, :now)"
    )->execute([
        ':id'    => $txId,
        ':uid'   => $dr['user_id'],
        ':asset' => $asset,
        ':amt'   => $minorAmt,
        ':desc'  => $desc,
        ':admin' => $actor['id'],
        ':now'   => $now,
    ]);

    // 3. Mark deposit_request Approved.
    $pdo->prepare(
        "UPDATE deposit_requests
            SET status      = 'Approved',
                tx_id       = :tx,
                decided_by  = :admin,
                decided_at  = :now,
                updated_at  = :now
          WHERE id = :id"
    )->execute([':tx' => $txId, ':admin' => $actor['id'], ':now' => $now, ':id' => $reqId]);

    AuditLog::record([
        'action'         => 'admin.deposit_request_approve',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $dr['user_id'],
        'before'         => ['status' => 'Pending'],
        'after'          => [
            'status'       => 'Approved',
            'tx_id'        => $txId,
            'amount_minor' => $minorAmt,
            'asset'        => $asset,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

// 4. Send client notification (outside transaction).
$fmtAmt = rtrim(rtrim(number_format($dr['amount_display'], 8, '.', ''), '0'), '.');
$clientMessage = $note !== null && $note !== ''
    ? $note
    : "✅ Deposit Confirmed — Your deposit of {$fmtAmt} {$dr['asset']} has been successfully credited to your account. Transaction ID: {$txId}";

ClientNotify::emit($dr['user_id'], 'transaction', $clientMessage);

// Fetch updated balances for the response.
$balRow = $pdo->prepare(
    'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
       FROM balances WHERE user_id = :uid'
);
$balRow->execute([':uid' => $dr['user_id']]);
$bal = $balRow->fetch();

ciq_json([
    'ok'       => true,
    'tx_id'    => $txId,
    'balances' => [
        'fiat_minor'    => (int)$bal['fiat_minor'],
        'fiat_currency' => $bal['fiat_currency'],
        'btc_sat'       => (int)$bal['btc_sat'],
        'eth_wei_e9'    => (int)$bal['eth_wei_e9'],
        'usdt_minor'    => (int)$bal['usdt_minor'],
        'card_minor'    => (int)$bal['card_minor'],
    ],
]);
