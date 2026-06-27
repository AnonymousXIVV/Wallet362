<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/balance-history
 *
 * Returns the current authoritative balances for a user PLUS the full
 * audit-log timeline of admin balance injections (action='admin.balance_inject')
 * — newest first, capped at 200 entries.
 *
 * Used by the admin Balances panel so the operator sees:
 *   - the same numbers the user portal sees (no stale list-cache surprises)
 *   - exactly when, who, what changed, before → after
 *
 * Authorization mirrors balance_inject.php:
 *   Super Admin  — any user
 *   Office Mgr   — only users whose assigned agent belongs to the OM's office
 *   Team Leader  — 403
 *   Agent        — 403
 *
 * 200: {
 *   user:    { id, name, email },
 *   balance: { fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at },
 *   history: [
 *     { id, asset, balance_key, before_minor, after_minor, delta_minor,
 *       tx_id, tx_type, actor_admin_id, actor_role, actor_name, created_at }
 *   ]
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor    = AuthGuard::requireAdmin();
$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may view balance history', 403);
}
if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare(
    'SELECT id, name, email, agent_id FROM users WHERE id = :id LIMIT 1'
);
$userStmt->execute([':id' => $userId]);
$targetUser = $userStmt->fetch();

if (!$targetUser) {
    ciq_error('not_found', 'user not found', 404);
}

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

// --- Current balances row ---------------------------------------------------
$balStmt = $pdo->prepare(
    'SELECT fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at
       FROM balances
      WHERE user_id = :uid
      LIMIT 1'
);
$balStmt->execute([':uid' => $userId]);
$bal = $balStmt->fetch() ?: [];

$balance = [
    'fiat_minor'    => (int)($bal['fiat_minor']    ?? 0),
    'fiat_currency' =>      ($bal['fiat_currency'] ?? 'USD'),
    'btc_sat'       => (int)($bal['btc_sat']       ?? 0),
    'eth_wei_e9'    => (int)($bal['eth_wei_e9']    ?? 0),
    'usdt_minor'    => (int)($bal['usdt_minor']    ?? 0),
    'card_minor'    => (int)($bal['card_minor']    ?? 0),
    'updated_at'    =>      ($bal['updated_at']    ?? null),
];

// --- Audit log: admin.balance_inject events for this user -------------------
$histStmt = $pdo->prepare(
    "SELECT al.id, al.actor_admin_id, al.actor_role,
            al.before_json, al.after_json, al.created_at,
            ad.name AS actor_name
       FROM audit_log al
       LEFT JOIN admins ad ON ad.id = al.actor_admin_id
      WHERE al.target_user_id = :uid
        AND al.action = 'admin.balance_inject'
      ORDER BY al.created_at DESC, al.id DESC
      LIMIT 200"
);
$histStmt->execute([':uid' => $userId]);
$rows = $histStmt->fetchAll();

// Reverse-map balance column → asset ticker for the UI.
$columnToAsset = [
    'fiat_minor' => 'USD',
    'btc_sat'    => 'BTC',
    'eth_wei_e9' => 'ETH',
    'usdt_minor' => 'USDT',
    'card_minor' => 'CARD',
];

$history = [];
foreach ($rows as $r) {
    $before = $r['before_json'] ? json_decode($r['before_json'], true) : [];
    $after  = $r['after_json']  ? json_decode($r['after_json'],  true) : [];
    if (!is_array($before)) $before = [];
    if (!is_array($after))  $after  = [];

    // Determine which balance column this entry touched. The injector
    // writes exactly one balance key into both `before` and `after`, plus
    // tx_id/tx_type/amount_minor metadata into `after`.
    $balanceKey = null;
    foreach (array_keys($before) as $k) {
        if (isset($columnToAsset[$k])) { $balanceKey = $k; break; }
    }
    if ($balanceKey === null) {
        foreach (array_keys($after) as $k) {
            if (isset($columnToAsset[$k])) { $balanceKey = $k; break; }
        }
    }
    // Skip malformed entries instead of dropping the whole response.
    if ($balanceKey === null) continue;

    $beforeMinor = (int)($before[$balanceKey] ?? 0);
    $afterMinor  = (int)($after[$balanceKey]  ?? 0);

    $history[] = [
        'id'             => $r['id'],
        'asset'          => $columnToAsset[$balanceKey],
        'balance_key'    => $balanceKey,
        'before_minor'   => $beforeMinor,
        'after_minor'    => $afterMinor,
        'delta_minor'    => $afterMinor - $beforeMinor,
        'tx_id'          => $after['tx_id']        ?? null,
        'tx_type'        => $after['tx_type']      ?? null,
        'actor_admin_id' => $r['actor_admin_id'],
        'actor_role'     => $r['actor_role'],
        'actor_name'     => $r['actor_name'] ?? null,
        'created_at'     => $r['created_at'],
    ];
}

ciq_json([
    'user' => [
        'id'    => $targetUser['id'],
        'name'  => $targetUser['name'],
        'email' => $targetUser['email'],
    ],
    'balance' => $balance,
    'history' => $history,
]);
