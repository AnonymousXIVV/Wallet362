<?php
declare(strict_types=1);

/**
 * POST /api/client/logout
 *
 * Clears the cookie pair (httpOnly JWT + CSRF). Distinct from
 * /logout-everywhere — does NOT bump token_version, so other devices stay
 * signed in. Always returns 200, even if no cookie was present, so the SPA
 * can call this idempotently on every "Sign out" click.
 */

use CIQ\Db;
use CIQ\Lib\Cookies;

// Mark session as ended before clearing the cookie.
try {
    $tok = $_COOKIE[Cookies::CLIENT_JWT] ?? '';
    if ($tok !== '') {
        $parts = explode('.', $tok);
        if (count($parts) === 3) {
            $pad = strlen($parts[1]) % 4;
            $jti = json_decode(base64_decode(strtr($parts[1] . ($pad ? str_repeat('=', 4 - $pad) : ''), '-_', '+/')), true)['jti'] ?? '';
            if ($jti !== '') {
                Db::pdo()->prepare("UPDATE sessions SET logged_out_at = :t WHERE session_key = :key")
                    ->execute([':t' => time(), ':key' => hash('sha256', $jti)]);
            }
        }
    }
} catch (\Throwable) {}

Cookies::clearJwt(Cookies::CLIENT_JWT);
// CSRF cookie is bound to the session — clear it too.
setcookie('ciq_csrf', '', [
    'expires'  => 1,
    'path'     => '/',
    'secure'   => false,
    'httponly' => false,
    'samesite' => 'Lax',
]);

ciq_json(['ok' => true]);
