<?php
declare(strict_types=1);

/**
 * GET /api/admin/me
 *
 * Returns the admin associated with the bearer token. Used by the admin
 * shell on page reload to confirm the session is still valid (and to hydrate
 * the current-user UI state).
 *
 * 200: { admin: {...} }
 * 401: missing / invalid / expired token
 * 403: account exists but is suspended/disabled
 */

use CIQ\Middleware\AuthGuard;

$admin = AuthGuard::requireAdmin();

ciq_json(['admin' => $admin]);
