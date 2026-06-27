<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Double-submit CSRF token.
 *
 * On login we set a non-httpOnly `ciq_csrf` cookie. Browser JS reads it and
 * echoes the value back as `X-CSRF-Token` on every state-changing request.
 * If an attacker on another origin tries to forge a request, the browser
 * will still send the cookie — but JS on the attacker's page cannot read it
 * (different origin), so the attacker cannot fill in the matching header.
 *
 * Bearer-token callers (mobile apps, server-to-server, our current SPAs in
 * fallback mode) are exempt — their token isn't auto-attached by the browser
 * so CSRF doesn't apply.
 */
final class Csrf
{
    public const TTL_SECONDS = 24 * 3600;

    public static function newToken(): string
    {
        return bin2hex(random_bytes(24));
    }

    /**
     * Enforce CSRF on a state-changing request that authenticated via cookie.
     * Bails with 403 on mismatch. Safe to call on every POST/PATCH/PUT/DELETE.
     */
    public static function requireMatch(): void
    {
        $cookie = $_COOKIE[Cookies::CSRF] ?? null;
        $header = self::headerValue();
        if (!is_string($cookie) || $cookie === '' ||
            !is_string($header) || $header === '' ||
            !hash_equals($cookie, $header)) {
            ciq_error('csrf_mismatch', 'missing or invalid X-CSRF-Token header', 403);
        }
    }

    private static function headerValue(): ?string
    {
        $direct = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        if (is_string($direct) && $direct !== '') return $direct;

        if (function_exists('getallheaders')) {
            foreach (getallheaders() as $k => $v) {
                if (strcasecmp($k, 'X-CSRF-Token') === 0 && is_string($v) && $v !== '') {
                    return $v;
                }
            }
        }
        return null;
    }
}
