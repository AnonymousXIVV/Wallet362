<?php
declare(strict_types=1);

/**
 * GET /api/admin/crypto/addresses
 *
 * Returns the full crypto address book — global pool + every client-specific
 * assignment. Open to any admin role; writes are restricted in the create /
 * update / revoke routes.
 *
 * 200: {
 *   global: [
 *     { id, asset, name, addresses: [...], status, created_at, updated_at }, ...
 *   ],
 *   client: [
 *     { id, client, clientEmail, user_id, asset, addresses, status,
 *       updated, created_at, updated_at }, ...
 *   ]
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$pdo = Db::pdo();

$globalStmt = $pdo->prepare(
    "SELECT ca.id, ca.asset, ca.asset_name, ca.network, ca.addresses_json,
            ca.status, ca.created_at, ca.updated_at
       FROM crypto_addresses ca
      WHERE ca.scope = 'global'
      ORDER BY ca.created_at DESC, ca.id DESC"
);
$globalStmt->execute();
$globalRows = $globalStmt->fetchAll();

$clientStmt = $pdo->prepare(
    "SELECT ca.id, ca.asset, ca.asset_name, ca.network, ca.addresses_json,
            ca.status, ca.client_email, ca.user_id,
            ca.created_at, ca.updated_at,
            u.name AS user_name
       FROM crypto_addresses ca
       LEFT JOIN users u ON u.id = ca.user_id
      WHERE ca.scope = 'client'
      ORDER BY ca.created_at DESC, ca.id DESC"
);
$clientStmt->execute();
$clientRows = $clientStmt->fetchAll();

$decode = static function (string $json): array {
    $arr = json_decode($json, true);
    return is_array($arr) ? array_values(array_filter(array_map('strval', $arr), static fn ($s) => $s !== '')) : [];
};

$global = array_map(static function (array $r) use ($decode): array {
    return [
        'id'         => $r['id'],
        'asset'      => $r['asset'],
        'name'       => $r['asset_name'] ?: $r['asset'],
        'network'    => $r['network'] ?: null,
        'addresses'  => $decode((string)$r['addresses_json']),
        'status'     => $r['status'],
        'created_at' => $r['created_at'],
        'updated_at' => $r['updated_at'],
    ];
}, $globalRows);

$client = array_map(static function (array $r) use ($decode): array {
    $clientName = $r['user_name'] ?: ($r['client_email'] ?: 'Unknown Client');
    return [
        'id'          => $r['id'],
        'client'      => $clientName,
        'clientEmail' => $r['client_email'],
        'user_id'     => $r['user_id'],
        'asset'       => $r['asset'],
        'network'     => $r['network'] ?: null,
        'addresses'   => $decode((string)$r['addresses_json']),
        'status'      => $r['status'],
        'updated'     => substr((string)$r['updated_at'], 0, 10),
        'created_at'  => $r['created_at'],
        'updated_at'  => $r['updated_at'],
    ];
}, $clientRows);

ciq_json([
    'global' => $global,
    'client' => $client,
]);
