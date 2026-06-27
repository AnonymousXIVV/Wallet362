<?php
declare(strict_types=1);

/**
 * POST /api/admin/crypto/addresses
 *
 * Adds a new entry to the deposit address book. Two scopes:
 *   scope='global'  → universal pool, available to every client for this asset
 *   scope='client'  → dedicated to one specific client (requires user_id)
 *
 * Authorization: Super Admin only — matches the SuperAdminPanel surface.
 *
 * Request body:
 *   scope     'global'|'client'   required
 *   asset     string (ticker)     required
 *   addresses string[]            required, 1..3 entries
 *   user_id   string              required when scope='client'
 *   asset_name string             optional display name
 *
 * 201: { entry: { id, scope, asset, name, addresses, status, client?, clientEmail?, user_id?, created_at, updated_at } }
 */

use CIQ\AuditLog;
use CIQ\Lib\CryptoAddressValidator;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may manage the deposit address book', 403);
}

$body = ciq_json_body();

$scope     = strtolower(trim((string)($body['scope'] ?? '')));
$asset     = strtoupper(trim((string)($body['asset'] ?? '')));
$assetName = trim((string)($body['asset_name'] ?? ''));
$network   = trim((string)($body['network'] ?? ''));
$userId    = trim((string)($body['user_id'] ?? ''));
$rawAddrs  = $body['addresses'] ?? [];

if (!in_array($scope, ['global', 'client'], true)) {
    ciq_error('bad_request', "scope must be 'global' or 'client'", 400);
}
if ($asset === '') {
    ciq_error('bad_request', 'asset is required', 400);
}
if (!is_array($rawAddrs)) {
    ciq_error('bad_request', 'addresses must be an array', 400);
}

$addresses = [];
foreach ($rawAddrs as $a) {
    $s = trim((string)$a);
    if ($s !== '') $addresses[] = $s;
}
if (count($addresses) === 0) {
    ciq_error('bad_request', 'at least one non-empty address is required', 400);
}
if (count($addresses) > 3) {
    ciq_error('bad_request', 'no more than 3 addresses per entry', 400);
}

CryptoAddressValidator::assertAllValid($asset, $addresses, $network !== '' ? $network : null);

$clientEmail = null;
$resolvedUserId = null;
if ($scope === 'client') {
    if ($userId === '') {
        ciq_error('bad_request', 'user_id is required for client-scope addresses', 400);
    }
    $userStmt = Db::pdo()->prepare(
        'SELECT id, email FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1'
    );
    $userStmt->execute([':id' => $userId]);
    $user = $userStmt->fetch();
    if (!$user) {
        ciq_error('not_found', 'client not found', 404);
    }
    $resolvedUserId = $user['id'];
    $clientEmail    = $user['email'];
}

// Enforce one Active address-set per (scope, asset[, user]). The 3-address
// cap per row is meaningless if admins can spin up parallel rows for the
// same asset, so we make duplicates a hard error here. Revoking an
// existing row (which flips its status to Deprecated) frees the slot.
$pdo = Db::pdo();
if ($scope === 'global') {
    $dupStmt = $pdo->prepare(
        "SELECT id FROM crypto_addresses
          WHERE scope = 'global' AND asset = :asset AND status = 'Active'
            AND (network IS NULL AND :network_null IS NULL
                 OR network = :network)
          LIMIT 1"
    );
    $dupStmt->execute([
        ':asset'        => $asset,
        ':network_null' => $network !== '' ? $network : null,
        ':network'      => $network !== '' ? $network : null,
    ]);
} else {
    $dupStmt = $pdo->prepare(
        "SELECT id FROM crypto_addresses
          WHERE scope = 'client' AND asset = :asset AND user_id = :uid AND status = 'Active'
            AND (network IS NULL AND :network_null IS NULL
                 OR network = :network)
          LIMIT 1"
    );
    $dupStmt->execute([
        ':asset'        => $asset,
        ':uid'          => $resolvedUserId,
        ':network_null' => $network !== '' ? $network : null,
        ':network'      => $network !== '' ? $network : null,
    ]);
}
if ($dupStmt->fetch()) {
    $netLabel = $network !== '' ? " ($network)" : '';
    ciq_error(
        'conflict',
        $scope === 'global'
            ? "An active global $asset$netLabel address set already exists. Edit or revoke it first."
            : "This client already has an active $asset$netLabel address set. Edit or revoke it first.",
        409
    );
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$id  = Ulid::generate();

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO crypto_addresses
           (id, scope, asset, asset_name, network, user_id, client_email,
            addresses_json, status, created_by, created_at, updated_at)
         VALUES
           (:id, :scope, :asset, :name, :network, :uid, :email,
            :addrs, :status, :by, :ts, :ts)'
    )->execute([
        ':id'      => $id,
        ':scope'   => $scope,
        ':asset'   => $asset,
        ':name'    => $assetName !== '' ? $assetName : null,
        ':network' => $network !== '' ? $network : null,
        ':uid'     => $resolvedUserId,
        ':email'   => $clientEmail,
        ':addrs'   => json_encode($addresses, JSON_UNESCAPED_SLASHES),
        ':status'  => 'Active',
        ':by'      => $actor['id'],
        ':ts'      => $now,
    ]);

    AuditLog::record([
        'action'         => $scope === 'global'
                             ? 'admin.crypto_address_global_create'
                             : 'admin.crypto_address_client_create',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $resolvedUserId,
        'after'          => [
            'id'        => $id,
            'scope'     => $scope,
            'asset'     => $asset,
            'addresses' => $addresses,
            'client'    => $clientEmail,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

$entry = [
    'id'         => $id,
    'scope'      => $scope,
    'asset'      => $asset,
    'name'       => $assetName !== '' ? $assetName : $asset,
    'network'    => $network !== '' ? $network : null,
    'addresses'  => $addresses,
    'status'     => 'Active',
    'created_at' => $now,
    'updated_at' => $now,
];
if ($scope === 'client') {
    // Look up the client name for the response so the admin UI can render
    // it without an extra round-trip.
    $nameStmt = Db::pdo()->prepare('SELECT name FROM users WHERE id = :id LIMIT 1');
    $nameStmt->execute([':id' => $resolvedUserId]);
    $entry['client']      = $nameStmt->fetchColumn() ?: ($clientEmail ?? 'Unknown');
    $entry['clientEmail'] = $clientEmail;
    $entry['user_id']     = $resolvedUserId;
    $entry['updated']     = substr($now, 0, 10);
}

ciq_json(['entry' => $entry], 201);
