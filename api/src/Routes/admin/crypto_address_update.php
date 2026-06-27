<?php
declare(strict_types=1);

/**
 * PATCH /api/admin/crypto/addresses/{id}
 *
 * Updates the addresses array (and optionally status) of an existing entry.
 * Scope, asset and ownership are immutable — create a new entry instead.
 *
 * Authorization: Super Admin only.
 *
 * Request body:
 *   addresses string[] required, 1..3 entries
 *   status    string   optional, one of Active|Deprecated|Blacklisted
 *
 * 200: { entry: {...same shape as list...} }
 */

use CIQ\AuditLog;
use CIQ\Lib\CryptoAddressValidator;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may manage the deposit address book', 403);
}

$id = trim((string)($_GET['address_id'] ?? ''));
if ($id === '') {
    ciq_error('bad_request', 'address_id is required', 400);
}

$body     = ciq_json_body();
$rawAddrs = $body['addresses'] ?? null;
$status   = isset($body['status']) ? trim((string)$body['status']) : null;
$network  = array_key_exists('network', $body) ? trim((string)$body['network']) : false;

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
if ($status !== null && !in_array($status, ['Active', 'Deprecated', 'Blacklisted'], true)) {
    ciq_error('bad_request', 'status must be Active, Deprecated or Blacklisted', 400);
}

$pdo = Db::pdo();
$existingStmt = $pdo->prepare(
    'SELECT id, scope, asset, asset_name, network, user_id, client_email,
            addresses_json, status, created_at
       FROM crypto_addresses
      WHERE id = :id LIMIT 1'
);
$existingStmt->execute([':id' => $id]);
$existing = $existingStmt->fetch();
if (!$existing) {
    ciq_error('not_found', 'address entry not found', 404);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$newStatus  = $status ?? $existing['status'];
$newNetwork = $network !== false ? ($network !== '' ? $network : null) : ($existing['network'] ?? null);

CryptoAddressValidator::assertAllValid(
    (string)$existing['asset'],
    $addresses,
    $newNetwork !== null && $newNetwork !== '' ? $newNetwork : null
);

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE crypto_addresses
            SET addresses_json = :addrs,
                status         = :status,
                network        = :network,
                updated_at     = :ts
          WHERE id = :id'
    )->execute([
        ':addrs'   => json_encode($addresses, JSON_UNESCAPED_SLASHES),
        ':status'  => $newStatus,
        ':network' => $newNetwork,
        ':ts'      => $now,
        ':id'      => $id,
    ]);

    AuditLog::record([
        'action'         => $existing['scope'] === 'global'
                             ? 'admin.crypto_address_global_update'
                             : 'admin.crypto_address_client_update',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $existing['user_id'],
        'before'         => [
            'addresses' => json_decode((string)$existing['addresses_json'], true) ?: [],
            'status'    => $existing['status'],
        ],
        'after'          => [
            'addresses' => $addresses,
            'status'    => $newStatus,
            'asset'     => $existing['asset'],
            'client'    => $existing['client_email'],
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

$entry = [
    'id'         => $existing['id'],
    'scope'      => $existing['scope'],
    'asset'      => $existing['asset'],
    'name'       => $existing['asset_name'] ?: $existing['asset'],
    'network'    => $newNetwork,
    'addresses'  => $addresses,
    'status'     => $newStatus,
    'created_at' => $existing['created_at'],
    'updated_at' => $now,
];
if ($existing['scope'] === 'client') {
    $nameStmt = $pdo->prepare('SELECT name FROM users WHERE id = :id LIMIT 1');
    $nameStmt->execute([':id' => $existing['user_id']]);
    $entry['client']      = $nameStmt->fetchColumn() ?: ($existing['client_email'] ?: 'Unknown');
    $entry['clientEmail'] = $existing['client_email'];
    $entry['user_id']     = $existing['user_id'];
    $entry['updated']     = substr($now, 0, 10);
}

ciq_json(['entry' => $entry]);
