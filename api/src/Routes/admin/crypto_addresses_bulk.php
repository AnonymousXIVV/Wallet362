<?php
declare(strict_types=1);

/**
 * POST /api/admin/crypto/addresses/bulk
 *
 * Bulk-imports many entries at once (mirrors the CSV upload modal in the
 * admin UI). The whole import runs in one transaction so a malformed row
 * leaves the table untouched.
 *
 * Authorization: Super Admin only.
 *
 * Request body:
 *   rows: [
 *     { scope: 'global'|'client', asset, addresses: [...], email?, asset_name? },
 *     ...
 *   ]
 *
 * 201: { entries: [...same shape as list...], imported: <int> }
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
$rows = $body['rows'] ?? null;
if (!is_array($rows) || count($rows) === 0) {
    ciq_error('bad_request', 'rows must be a non-empty array', 400);
}
if (count($rows) > 500) {
    ciq_error('bad_request', 'cannot import more than 500 rows at once', 400);
}

// --- Validate every row up front so we don't half-import on failure -----
$prepared = [];
$emailsToResolve = [];
foreach ($rows as $idx => $row) {
    if (!is_array($row)) {
        ciq_error('bad_request', "row $idx is not an object", 400);
    }
    $scope = strtolower(trim((string)($row['scope'] ?? '')));
    $asset = strtoupper(trim((string)($row['asset'] ?? '')));
    $rawAddrs = $row['addresses'] ?? [];
    $email = isset($row['email']) ? trim((string)$row['email']) : '';
    $assetName = isset($row['asset_name']) ? trim((string)$row['asset_name']) : '';

    if (!in_array($scope, ['global', 'client'], true)) {
        ciq_error('bad_request', "row $idx: scope must be 'global' or 'client'", 400);
    }
    if ($asset === '') {
        ciq_error('bad_request', "row $idx: asset is required", 400);
    }
    if (!is_array($rawAddrs)) {
        ciq_error('bad_request', "row $idx: addresses must be an array", 400);
    }
    $addresses = [];
    foreach ($rawAddrs as $a) {
        $s = trim((string)$a);
        if ($s !== '') $addresses[] = $s;
    }
    if (count($addresses) === 0) {
        ciq_error('bad_request', "row $idx: at least one non-empty address is required", 400);
    }
    if (count($addresses) > 3) {
        ciq_error('bad_request', "row $idx: no more than 3 addresses per entry", 400);
    }
    if ($scope === 'client') {
        if ($email === '') {
            ciq_error('bad_request', "row $idx: email is required for client-scope rows", 400);
        }
        $emailsToResolve[strtolower($email)] = true;
    }

    $prepared[] = [
        'scope'      => $scope,
        'asset'      => $asset,
        'asset_name' => $assetName,
        'addresses'  => $addresses,
        'email'      => $email,
        'network'    => isset($row['network']) ? trim((string)$row['network']) : '',
    ];
}

foreach ($prepared as $idx => $row) {
    $net = $row['network'] !== '' ? $row['network'] : null;
    foreach ($row['addresses'] as $addr) {
        $result = CryptoAddressValidator::validate($row['asset'], $addr, $net);
        if (!$result['ok']) {
            ciq_error('bad_request', "row $idx: " . ($result['reason'] ?? 'Invalid address format'), 400);
        }
    }
}

// --- Resolve all referenced client emails in one query -------------------
$emailToUser = [];
if (!empty($emailsToResolve)) {
    $list = array_keys($emailsToResolve);
    $placeholders = implode(',', array_fill(0, count($list), '?'));
    $stmt = Db::pdo()->prepare(
        "SELECT id, email FROM users
          WHERE deleted_at IS NULL
            AND LOWER(email) IN ($placeholders)"
    );
    $stmt->execute($list);
    foreach ($stmt->fetchAll() as $u) {
        $emailToUser[strtolower((string)$u['email'])] = $u;
    }
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');
$entries = [];

// Pre-check: every (scope, asset[, user]) slot must be free in the DB AND
// must not be requested twice within this same batch. One row per slot is
// what makes the "max 3 addresses per asset" cap actually mean something.
$batchSeen = [];
foreach ($prepared as $idx => $row) {
    if ($row['scope'] === 'global') {
        $key = "global|{$row['asset']}";
    } else {
        $u = $emailToUser[strtolower($row['email'])] ?? null;
        $uid = $u['id'] ?? '';
        $key = "client|{$row['asset']}|{$uid}|" . strtolower($row['email']);
    }
    if (isset($batchSeen[$key])) {
        ciq_error(
            'conflict',
            "row $idx: duplicate {$row['asset']} entry within this import — collapse into a single row (max 3 addresses).",
            409
        );
    }
    $batchSeen[$key] = true;

    if ($row['scope'] === 'global') {
        $dupStmt = $pdo->prepare(
            "SELECT id FROM crypto_addresses
              WHERE scope = 'global' AND asset = :asset AND status = 'Active' LIMIT 1"
        );
        $dupStmt->execute([':asset' => $row['asset']]);
    } else {
        $u = $emailToUser[strtolower($row['email'])] ?? null;
        if (!$u) continue; // user can't be resolved → skip dup check; insert will store with user_id=null
        $dupStmt = $pdo->prepare(
            "SELECT id FROM crypto_addresses
              WHERE scope = 'client' AND asset = :asset AND user_id = :uid AND status = 'Active' LIMIT 1"
        );
        $dupStmt->execute([':asset' => $row['asset'], ':uid' => $u['id']]);
    }
    if ($dupStmt->fetch()) {
        ciq_error(
            'conflict',
            $row['scope'] === 'global'
                ? "row $idx: an active global {$row['asset']} entry already exists — edit or revoke it first."
                : "row $idx: client {$row['email']} already has an active {$row['asset']} entry — edit or revoke it first.",
            409
        );
    }
}

$pdo->beginTransaction();
try {
    $insert = $pdo->prepare(
        'INSERT INTO crypto_addresses
           (id, scope, asset, asset_name, user_id, client_email,
            addresses_json, status, created_by, created_at, updated_at)
         VALUES
           (:id, :scope, :asset, :name, :uid, :email,
            :addrs, :status, :by, :ts, :ts)'
    );

    foreach ($prepared as $row) {
        $userId      = null;
        $clientEmail = null;
        if ($row['scope'] === 'client') {
            $key = strtolower($row['email']);
            $u   = $emailToUser[$key] ?? null;
            $userId      = $u['id']    ?? null;       // may stay null if email not yet a user
            $clientEmail = $u['email'] ?? $row['email'];
        }
        $id = Ulid::generate();
        $insert->execute([
            ':id'     => $id,
            ':scope'  => $row['scope'],
            ':asset'  => $row['asset'],
            ':name'   => $row['asset_name'] !== '' ? $row['asset_name'] : null,
            ':uid'    => $userId,
            ':email'  => $clientEmail,
            ':addrs'  => json_encode($row['addresses'], JSON_UNESCAPED_SLASHES),
            ':status' => 'Active',
            ':by'     => $actor['id'],
            ':ts'     => $now,
        ]);

        $entry = [
            'id'         => $id,
            'scope'      => $row['scope'],
            'asset'      => $row['asset'],
            'name'       => $row['asset_name'] !== '' ? $row['asset_name'] : $row['asset'],
            'addresses'  => $row['addresses'],
            'status'     => 'Active',
            'created_at' => $now,
            'updated_at' => $now,
        ];
        if ($row['scope'] === 'client') {
            $entry['client']      = $clientEmail ?: 'Unknown';
            $entry['clientEmail'] = $clientEmail;
            $entry['user_id']     = $userId;
            $entry['updated']     = substr($now, 0, 10);
        }
        $entries[] = $entry;
    }

    AuditLog::record([
        'action'         => 'admin.crypto_address_bulk_import',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'after'          => [
            'count'  => count($entries),
            'global' => count(array_filter($entries, static fn ($e) => $e['scope'] === 'global')),
            'client' => count(array_filter($entries, static fn ($e) => $e['scope'] === 'client')),
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// Fill in client display names for response (single query).
$missingNames = array_filter($entries, static fn ($e) => $e['scope'] === 'client' && !empty($e['user_id']));
if ($missingNames) {
    $ids = array_unique(array_map(static fn ($e) => $e['user_id'], $missingNames));
    $placeholders = implode(',', array_fill(0, count($ids), '?'));
    $stmt = $pdo->prepare("SELECT id, name FROM users WHERE id IN ($placeholders)");
    $stmt->execute(array_values($ids));
    $idToName = [];
    foreach ($stmt->fetchAll() as $r) {
        $idToName[$r['id']] = $r['name'];
    }
    foreach ($entries as &$e) {
        if ($e['scope'] === 'client' && !empty($e['user_id']) && isset($idToName[$e['user_id']])) {
            $e['client'] = $idToName[$e['user_id']];
        }
    }
    unset($e);
}

ciq_json(['entries' => $entries, 'imported' => count($entries)], 201);
