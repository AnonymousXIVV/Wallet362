<?php
declare(strict_types=1);

/**
 * POST /api/admin/crypto/addresses/{id}/revoke
 *
 * Marks an address entry as Deprecated. Soft state change — the row stays
 * in the table for audit/history; the user-facing endpoint filters it out.
 *
 * Authorization: Super Admin only.
 *
 * 200: { entry: {...} }
 */

use CIQ\AuditLog;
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

$pdo = Db::pdo();
$existingStmt = $pdo->prepare(
    'SELECT id, scope, asset, asset_name, user_id, client_email,
            addresses_json, status, created_at
       FROM crypto_addresses
      WHERE id = :id LIMIT 1'
);
$existingStmt->execute([':id' => $id]);
$existing = $existingStmt->fetch();
if (!$existing) {
    ciq_error('not_found', 'address entry not found', 404);
}
if ($existing['status'] === 'Deprecated') {
    // Idempotent — no error, just return the row as-is.
    $entry = build_entry_payload($existing);
    ciq_json(['entry' => $entry]);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->beginTransaction();
try {
    $pdo->prepare(
        "UPDATE crypto_addresses
            SET status = 'Deprecated', updated_at = :ts
          WHERE id = :id"
    )->execute([':ts' => $now, ':id' => $id]);

    AuditLog::record([
        'action'         => $existing['scope'] === 'global'
                             ? 'admin.crypto_address_global_revoke'
                             : 'admin.crypto_address_client_revoke',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $existing['user_id'],
        'before'         => ['status' => $existing['status']],
        'after'          => [
            'status' => 'Deprecated',
            'asset'  => $existing['asset'],
            'client' => $existing['client_email'],
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

$existing['status']     = 'Deprecated';
$existing['updated_at'] = $now;

ciq_json(['entry' => build_entry_payload($existing)]);

// ---------------------------------------------------------------------------
function build_entry_payload(array $row): array
{
    $addrs = json_decode((string)$row['addresses_json'], true);
    $addrs = is_array($addrs) ? array_values(array_filter(array_map('strval', $addrs), static fn ($s) => $s !== '')) : [];

    $entry = [
        'id'         => $row['id'],
        'scope'      => $row['scope'],
        'asset'      => $row['asset'],
        'name'       => $row['asset_name'] ?: $row['asset'],
        'addresses'  => $addrs,
        'status'     => $row['status'],
        'created_at' => $row['created_at'],
        'updated_at' => $row['updated_at'] ?? $row['created_at'],
    ];

    if ($row['scope'] === 'client') {
        $nameStmt = \CIQ\Db::pdo()->prepare('SELECT name FROM users WHERE id = :id LIMIT 1');
        $nameStmt->execute([':id' => $row['user_id']]);
        $entry['client']      = $nameStmt->fetchColumn() ?: ($row['client_email'] ?: 'Unknown');
        $entry['clientEmail'] = $row['client_email'];
        $entry['user_id']     = $row['user_id'];
        $entry['updated']     = substr((string)$entry['updated_at'], 0, 10);
    }

    return $entry;
}
