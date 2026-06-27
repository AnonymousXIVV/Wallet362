<?php
declare(strict_types=1);

/**
 * GET /api/client/crypto/addresses?asset=BTC
 *
 * Returns the list of Active deposit addresses the calling client should
 * use for a given asset. Resolution rules:
 *
 *   1. If any client-scope row exists for this user (matched by user_id OR
 *      by client_email) with status='Active', return its addresses.
 *   2. Otherwise, return the union of every global-scope, Active addresses
 *      list for this asset.
 *   3. If neither exists, the response carries `provisioned: false` and the
 *      addresses array is empty — the user UI must surface this as an
 *      error (do NOT auto-generate placeholder addresses) AND a
 *      throttled admin notification is emitted so a Super Admin can
 *      provision the missing asset.
 *
 * The de-dup + cap-at-3 step at the end guarantees the user UI never sees
 * more than 3 addresses for a given asset, regardless of how many entries
 * an admin created.
 *
 * 200: {
 *   asset: 'BTC',
 *   scope: 'client'|'global'|'none',
 *   provisioned: true|false,
 *   addresses: [string, …]   // 0..3 entries, deduped
 * }
 */

use CIQ\Db;
use CIQ\Lib\AdminNotify;
use CIQ\Middleware\AuthGuard;

$user  = AuthGuard::requireClient();
$asset = strtoupper(trim((string)($_GET['asset'] ?? '')));
if ($asset === '') {
    ciq_error('bad_request', 'asset query param is required', 400);
}

$pdo = Db::pdo();

$decode = static function ($json): array {
    $arr = json_decode((string)$json, true);
    return is_array($arr)
        ? array_values(array_filter(array_map('strval', $arr), static fn ($s) => $s !== ''))
        : [];
};

// Step 1 — client-specific rows (matched by user_id OR by email snapshot).
$clientStmt = $pdo->prepare(
    "SELECT addresses_json, network
       FROM crypto_addresses
      WHERE scope = 'client'
        AND status = 'Active'
        AND asset = :asset
        AND (user_id = :uid OR LOWER(client_email) = LOWER(:email))
      ORDER BY updated_at DESC"
);
$clientStmt->execute([
    ':asset' => $asset,
    ':uid'   => $user['id'],
    ':email' => $user['email'],
]);

// networkMap: keyed by network label ('' for unset), value = ordered unique addresses
$networkMap    = [];
$resolvedScope = null;

foreach ($clientStmt->fetchAll() as $r) {
    $net   = (string)($r['network'] ?? '');
    $addrs = $decode($r['addresses_json']);
    if (empty($addrs)) continue;
    if (!isset($networkMap[$net])) $networkMap[$net] = [];
    foreach ($addrs as $a) {
        if (!in_array($a, $networkMap[$net], true)) $networkMap[$net][] = $a;
    }
}
if (!empty($networkMap)) $resolvedScope = 'client';

// Step 2 — global pool fall-back.
if ($resolvedScope === null) {
    $globalStmt = $pdo->prepare(
        "SELECT addresses_json, network
           FROM crypto_addresses
          WHERE scope = 'global'
            AND status = 'Active'
            AND asset = :asset
          ORDER BY created_at ASC"
    );
    $globalStmt->execute([':asset' => $asset]);
    foreach ($globalStmt->fetchAll() as $r) {
        $net   = (string)($r['network'] ?? '');
        $addrs = $decode($r['addresses_json']);
        if (empty($addrs)) continue;
        if (!isset($networkMap[$net])) $networkMap[$net] = [];
        foreach ($addrs as $a) {
            if (!in_array($a, $networkMap[$net], true)) $networkMap[$net][] = $a;
        }
    }
    if (!empty($networkMap)) $resolvedScope = 'global';
}

// Step 3 — nothing provisioned.
if (empty($networkMap)) {
    notify_admins_unprovisioned($user, $asset);
    ciq_json([
        'asset'       => $asset,
        'scope'       => 'none',
        'provisioned' => false,
        'addresses'   => [],
        'network'     => null,
        'networks'    => [],
    ]);
}

// Build the networks array: [{network, addresses}, …], cap each bucket at 3.
$networksArray   = [];
$allAddresses    = [];
$resolvedNetwork = null;
foreach ($networkMap as $net => $addrs) {
    $capped = array_slice($addrs, 0, 3);
    $networksArray[] = [
        'network'   => $net !== '' ? $net : null,
        'addresses' => $capped,
    ];
    foreach ($capped as $a) {
        if (!in_array($a, $allAddresses, true)) $allAddresses[] = $a;
    }
    if ($resolvedNetwork === null && $net !== '') $resolvedNetwork = $net;
}
$allAddresses = array_slice($allAddresses, 0, 3);

ciq_json([
    'asset'       => $asset,
    'scope'       => $resolvedScope,
    'provisioned' => true,
    'addresses'   => $allAddresses,
    'network'     => $resolvedNetwork,
    'networks'    => $networksArray,
]);

// ---------------------------------------------------------------------------
/**
 * Emit a throttled "client wants to deposit ASSET but no address is set"
 * notification to the admin audience. Throttling: at most one notification
 * per (user, asset) per 24h, so a client clicking Generate repeatedly
 * doesn't flood the inbox.
 */
function notify_admins_unprovisioned(array $user, string $asset): void
{
    $pdo = Db::pdo();

    $check = $pdo->prepare(
        "SELECT COUNT(*) FROM admin_notifications
          WHERE link_user_id = :uid
            AND kind = 'crypto_address_request'
            AND link_id = :asset
            AND created_at > datetime('now', '-1 day')"
    );
    $check->execute([':uid' => $user['id'], ':asset' => $asset]);
    if ((int)$check->fetchColumn() > 0) return;

    $title = "Deposit address needed: {$asset}";
    $body  = sprintf(
        '%s (%s) tried to generate a %s deposit address but none is provisioned. ' .
        'Open the Crypto Address Book to add a global or client-specific entry.',
        $user['name'] ?? $user['email'] ?? 'A client',
        $user['email'] ?? '—',
        $asset
    );

    AdminNotify::emitForUser(
        $user['id'],
        'crypto_address_request',
        $title,
        $body,
        'crypto_address',
        $asset
    );
}
