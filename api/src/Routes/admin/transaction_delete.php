<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/transactions/{id}
 *
 * Permanently removes a single transaction row from the ledger.
 * Optionally reverses the balance impact when `reverse_balance` is true.
 *
 * Authorization: Super Admin only.
 *
 * URL segment: {id} captured by the front controller into $_GET['transaction_id'].
 *
 * Request body (JSON, all optional):
 *   reverse_balance  bool   default false
 *                           When true AND the transaction status is Completed,
 *                           the matching balance column is decremented by
 *                           the transaction's amount_minor so the account
 *                           returns to the pre-transaction state.
 *
 * 200: { deleted: true, transaction_id: "..." }
 * 403: role not allowed
 * 404: transaction not found
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor   = AuthGuard::requireAdmin();
$actorId = $actor['id'];
$role    = $actor['role'];

if ($role !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete transactions', 403);
}

$txId = trim((string)($_GET['transaction_id'] ?? ''));
if ($txId === '') ciq_error('bad_request', 'transaction id is required', 400);

$pdo = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT id, user_id, asset, amount_minor, status
       FROM transactions
      WHERE id = :id
      LIMIT 1'
);
$stmt->execute([':id' => $txId]);
$tx = $stmt->fetch();

if (!$tx) ciq_error('not_found', 'transaction not found', 404);

$body           = ciq_json_body();
$reverseBalance = !empty($body['reverse_balance']);

// Map asset ticker → balances column.
$assetColumn = match (strtoupper((string)$tx['asset'])) {
    'USD'   => 'fiat_minor',
    'BTC'   => 'btc_sat',
    'ETH'   => 'eth_wei_e9',
    'USDT'  => 'usdt_minor',
    'CARD'  => 'card_minor',
    default => null,
};

$pdo->beginTransaction();
try {
    // Optionally reverse the balance impact before deleting the row.
    if ($reverseBalance
        && $assetColumn !== null
        && strtolower((string)$tx['status']) === 'completed'
    ) {
        $pdo->prepare(
            "UPDATE balances
                SET {$assetColumn} = MAX(0, {$assetColumn} - :delta)
              WHERE user_id = :uid"
        )->execute([
            ':delta' => (int)$tx['amount_minor'],
            ':uid'   => (string)$tx['user_id'],
        ]);
    }

    $pdo->prepare('DELETE FROM transactions WHERE id = :id')
        ->execute([':id' => $txId]);

    AuditLog::record([
        'action'          => 'admin.transaction_delete',
        'actor_admin_id'  => $actorId,
        'actor_role'      => $role,
        'target_user_id'  => (string)$tx['user_id'],
        'before'          => [
            'tx_id'           => $txId,
            'asset'           => $tx['asset'],
            'amount_minor'    => (int)$tx['amount_minor'],
            'status'          => $tx['status'],
            'reverse_balance' => $reverseBalance,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['deleted' => true, 'transaction_id' => $txId]);
