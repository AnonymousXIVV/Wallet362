<?php
declare(strict_types=1);

/**
 * GET /api/client/me
 *
 * Returns the user associated with the bearer token, plus their balances
 * row (every user has exactly one — created atomically at register time).
 * Used by the wallet shell on page reload to confirm the session and
 * hydrate the dashboard.
 *
 * 200: { user: {...}, balances: {...} }
 * 401: missing / invalid / expired token, or wrong audience
 * 403: account suspended / blocked
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();

$stmt = Db::pdo()->prepare(
    'SELECT user_id, fiat_minor, fiat_currency, btc_sat, eth_wei_e9,
            usdt_minor, card_minor, updated_at
       FROM balances
      WHERE user_id = :uid
      LIMIT 1'
);
$stmt->execute([':uid' => $user['id']]);
$balances = $stmt->fetch() ?: null;

ciq_json([
    'user'     => $user,
    'balances' => $balances,
]);
