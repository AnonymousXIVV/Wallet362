<?php
declare(strict_types=1);

/**
 * POST /api/client/logout-everywhere
 *
 * Server-side global revocation: bumps `users.token_version` for the
 * authenticated user. Every JWT previously issued for this account
 * embedded the old `tv` claim and will fail AuthGuard::requireClient()
 * on its next call (which the frontend turns into the standard
 * "session expired" toast + redirect to /login).
 *
 * The caller's *own* token is invalidated too — this is intentional, the
 * UI clears the local JWT immediately after a 200 response and bounces
 * to /login. There is no "keep this device" exception by design.
 *
 * 200: { ok: true, token_version: <new int> }
 * 401: missing / invalid / expired token, or wrong audience
 * 403: account suspended / blocked
 */

use CIQ\Db;
use CIQ\Lib\Cookies;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();

// Best-effort cookie clear so the immediate next request from this browser
// has no stale credentials sitting in storage. The token_version bump below
// is the *real* enforcement — this is just UX cleanup.
Cookies::clearJwt(Cookies::CLIENT_JWT);

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

// Single atomic UPDATE … RETURNING so the new value comes back without
// a race against a concurrent logout-everywhere from another device.
$stmt = $pdo->prepare(
    'UPDATE users
        SET token_version = token_version + 1,
            updated_at    = :now
      WHERE id = :id
   RETURNING token_version'
);
$stmt->execute([':id' => $user['id'], ':now' => $now]);
$newVersion = (int)$stmt->fetchColumn();

ciq_json([
    'ok'            => true,
    'token_version' => $newVersion,
]);
