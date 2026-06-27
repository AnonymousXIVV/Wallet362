<?php
declare(strict_types=1);

/**
 * POST /api/admin/logout
 *
 * Clears the admin cookie pair. No server-side state change — the JWT in
 * use simply ages out of any cached session. Idempotent.
 */

use CIQ\Db;
use CIQ\Lib\Cookies;

// Mark session as ended before clearing the cookie.
try {
    $tok = $_COOKIE[Cookies::ADMIN_JWT] ?? '';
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

Cookies::clearJwt(Cookies::ADMIN_JWT);
setcookie('ciq_csrf', '', [
    'expires'  => 1,
    'path'     => '/',
    'secure'   => false,
    'httponly' => false,
    'samesite' => 'Lax',
]);

ciq_json(['ok' => true]);
