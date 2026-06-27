<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/balances/reset
 *
 * Resets ALL balances to zero for the target client.
 * Creates a transaction record + audit log entry for each non-zero asset,
 * all in one atomic DB transaction.
 *
 * Authorization: Super Admin only.
 *
 * 200: { reset: true, zeroed: [<asset>, ...] }
 * 403: caller is not Super Admin
 * 404: user not found
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may reset balances', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare('SELECT id, name FROM users WHERE id = :id LIMIT 1');
$userStmt->execute([':id' => $userId]);
$targetUser = $userStmt->fetch();
if (!$targetUser) {
    ciq_error('not_found', 'user not found', 404);
}

$balStmt = $pdo->prepare(
    'SELECT fiat_minor, btc_sat, eth_wei_e9, usdt_minor, card_minor
       FROM balances WHERE user_id = :uid LIMIT 1'
);
$balStmt->execute([':uid' => $userId]);
$currentBal = $balStmt->fetch();

if (!$currentBal) {
    ciq_json(['reset' => true, 'zeroed' => [], 'message' => 'No balance row found.']);
}

$assetMap = [
    'fiat_minor' => 'USD',
    'btc_sat'    => 'BTC',
    'eth_wei_e9' => 'ETH',
    'usdt_minor' => 'USDT',
    'card_minor' => 'CARD',
];

$now    = gmdate('Y-m-d\TH:i:s\Z');
$zeroed = [];

$pdo->beginTransaction();
try {
    foreach ($assetMap as $col => $asset) {
        $currentValue = (int)($currentBal[$col] ?? 0);
        if ($currentValue === 0) continue;

        $zeroed[] = $asset;
        $txId     = Ulid::generate();

        $pdo->prepare(
            "INSERT INTO transactions
                (id, user_id, type, asset, amount_minor, fee_minor, description, status, created_by, created_at)
             VALUES
                (:id, :uid, 'Adjustment', :asset, :amt, 0, :desc, 'Completed', :actor, :now)"
        )->execute([
            ':id'    => $txId,
            ':uid'   => $userId,
            ':asset' => $asset,
            ':amt'   => -$currentValue,
            ':desc'  => 'Balance reset to zero by administrator',
            ':actor' => $actor['id'],
            ':now'   => $now,
        ]);

        AuditLog::record([
            'action'          => 'admin.balance_inject',
            'actor_admin_id'  => $actor['id'],
            'actor_role'      => $actor['role'],
            'target_user_id'  => $userId,
            'before'          => [$col => $currentValue],
            'after'           => [
                $col           => 0,
                'tx_id'        => $txId,
                'tx_type'      => 'Adjustment',
                'amount_minor' => -$currentValue,
                'fee_minor'    => 0,
            ],
        ]);
    }

    $pdo->prepare(
        'UPDATE balances
            SET fiat_minor = 0, btc_sat = 0, eth_wei_e9 = 0,
                usdt_minor = 0, card_minor = 0, updated_at = :now
          WHERE user_id = :uid'
    )->execute([':now' => $now, ':uid' => $userId]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'reset'    => true,
    'zeroed'   => $zeroed,
    'balances' => [
        'fiat_minor'    => 0,
        'fiat_currency' => 'USD',
        'btc_sat'       => 0,
        'eth_wei_e9'    => 0,
        'usdt_minor'    => 0,
        'card_minor'    => 0,
        'updated_at'    => $now,
    ],
]);
