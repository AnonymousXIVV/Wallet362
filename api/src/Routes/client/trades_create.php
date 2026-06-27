<?php
declare(strict_types=1);

/**
 * POST /api/client/trades
 *
 * Convert one asset into another at the static USD-bridge rate (Pricing.php).
 * Two transactions rows are written for the same trade — a negative-amount
 * "Trade" row on the source asset and a positive-amount "Trade" row on the
 * target — plus the corresponding balances UPDATE. All in one DB transaction.
 *
 * KYC-gated.
 *
 * Body:
 *   from_asset         string  required  USD | BTC | ETH | USDT
 *   to_asset           string  required  same set, must differ from from_asset
 *   from_amount_minor  int     required  > 0, in source asset's minor units
 *
 * 201: {
 *   trade: {
 *     id, from_asset, from_amount_minor, to_asset, to_amount_minor,
 *     rate, created_at, debit_tx_id, credit_tx_id
 *   },
 *   balances: {...}
 * }
 * 400: invalid body
 * 409: KYC not Approved
 * 422: insufficient source balance, OR converted amount rounds to zero
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\Pricing;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$user = AuthGuard::requireClient();
if ($user['kyc_status'] !== 'Approved') {
    ciq_error(
        'kyc_required',
        sprintf('your KYC status is "%s" — trading requires Approved KYC', $user['kyc_status']),
        409
    );
}

$body = ciq_json_body();

$from = strtoupper(trim((string)($body['from_asset'] ?? '')));
$to   = strtoupper(trim((string)($body['to_asset']   ?? '')));
if (!in_array($from, Pricing::TRADABLE, true) || !in_array($to, Pricing::TRADABLE, true)) {
    ciq_error('bad_request', 'from_asset and to_asset must be one of: ' . implode(', ', Pricing::TRADABLE), 400);
}
if ($from === $to) {
    ciq_error('bad_request', 'from_asset and to_asset must differ', 400);
}
if (!isset($body['from_amount_minor']) || !is_int($body['from_amount_minor']) || $body['from_amount_minor'] <= 0) {
    ciq_error('bad_request', 'from_amount_minor must be a positive integer', 400);
}
$fromAmount = (int)$body['from_amount_minor'];

$toAmount = Pricing::convertMinor($fromAmount, $from, $to);
if ($toAmount <= 0) {
    ciq_error('unprocessable', 'amount is too small to convert into a non-zero amount of ' . $to, 422);
}

$snapshot = Pricing::snapshot($from, $to);
$pdo      = Db::pdo();
$colFrom  = Pricing::balanceColumn($from);
$colTo    = Pricing::balanceColumn($to);

$pdo->beginTransaction();
try {
    $balStmt = $pdo->prepare(
        'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
           FROM balances WHERE user_id = :uid'
    );
    $balStmt->execute([':uid' => $user['id']]);
    $bal = $balStmt->fetch();
    if (!$bal) {
        $pdo->rollBack();
        ciq_error('not_found', 'no balance row for this user', 404);
    }
    if ((int)$bal[$colFrom] < $fromAmount) {
        $pdo->rollBack();
        ciq_error(
            'insufficient_funds',
            sprintf('you have %d %s available; requested %d', (int)$bal[$colFrom], $from, $fromAmount),
            422
        );
    }

    $now      = gmdate('Y-m-d\TH:i:s\Z');
    $tradeId  = Ulid::generate();
    $debitId  = Ulid::generate();
    $creditId = Ulid::generate();
    $rateStr  = number_format($snapshot['rate'], 8, '.', '');
    $desc     = "Trade $from → $to @ $rateStr";

    // Apply the swap: debit source, credit target.
    $pdo->prepare(
        "UPDATE balances
            SET $colFrom = $colFrom - :fa,
                $colTo   = $colTo   + :ta,
                updated_at = :now
          WHERE user_id = :uid"
    )->execute([':fa' => $fromAmount, ':ta' => $toAmount, ':now' => $now, ':uid' => $user['id']]);

    // Two transactions rows so the ledger view shows both legs.
    $tx = $pdo->prepare(
        "INSERT INTO transactions
            (id, user_id, type, asset, amount_minor, description, status, created_by, created_at)
         VALUES
            (:id, :uid, 'Trade', :asset, :amt, :desc, 'Completed', NULL, :now)"
    );
    $tx->execute([
        ':id' => $debitId,  ':uid' => $user['id'], ':asset' => $from, ':amt' => -$fromAmount,
        ':desc' => $desc,   ':now' => $now,
    ]);
    $tx->execute([
        ':id' => $creditId, ':uid' => $user['id'], ':asset' => $to,   ':amt' => $toAmount,
        ':desc' => $desc,   ':now' => $now,
    ]);

    AuditLog::record([
        'action'         => 'client.trade',
        'target_user_id' => $user['id'],
        'after'          => [
            'trade_id'          => $tradeId,
            'from_asset'        => $from,
            'from_amount_minor' => $fromAmount,
            'to_asset'          => $to,
            'to_amount_minor'   => $toAmount,
            'rate'              => $snapshot['rate'],
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

$balStmt->execute([':uid' => $user['id']]);
$newBal = $balStmt->fetch();

ciq_json([
    'trade' => [
        'id'                => $tradeId,
        'from_asset'        => $from,
        'from_amount_minor' => $fromAmount,
        'to_asset'          => $to,
        'to_amount_minor'   => $toAmount,
        'rate'              => $snapshot['rate'],
        'from_price_usd'    => $snapshot['from_price_usd'],
        'to_price_usd'      => $snapshot['to_price_usd'],
        'created_at'        => $now,
        'debit_tx_id'       => $debitId,
        'credit_tx_id'      => $creditId,
    ],
    'balances' => [
        'fiat_minor'    => (int)$newBal['fiat_minor'],
        'fiat_currency' => $newBal['fiat_currency'],
        'btc_sat'       => (int)$newBal['btc_sat'],
        'eth_wei_e9'    => (int)$newBal['eth_wei_e9'],
        'usdt_minor'    => (int)$newBal['usdt_minor'],
        'card_minor'    => (int)$newBal['card_minor'],
        'updated_at'    => $newBal['updated_at'],
    ],
], 201);
