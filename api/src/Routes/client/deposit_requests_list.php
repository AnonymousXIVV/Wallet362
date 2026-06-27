<?php
declare(strict_types=1);

/**
 * GET /api/client/deposit-requests
 *
 * Returns the authenticated client's deposit requests, newest first.
 * 200: { deposit_requests: [ { id, asset, amount_display, address, network, status,
 *                              rejection_reason, created_at, decided_at } ] }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireClient();

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    "SELECT id, asset, amount_display, address, network, status,
            rejection_reason, created_at, decided_at
       FROM deposit_requests
      WHERE user_id = :uid
      ORDER BY created_at DESC
      LIMIT 50"
);
$stmt->execute([':uid' => $actor['id']]);
$rows = $stmt->fetchAll();

ciq_json(['deposit_requests' => $rows ?: []]);
