<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Cookie helpers for the dual-storage (Bearer header OR cookie) auth model.
 *
 * Cookie names:
 *   ciq_client_jwt    httpOnly  — client session
 *   ciq_admin_jwt     httpOnly  — admin session
 *   ciq_csrf          (NOT httpOnly) — double-submit CSRF token
 *
 * In dev (no HTTPS) Secure must be off, but SameSite=Lax still mitigates
 * basic CSRF for navigation-driven attacks. In prod (HTTPS) we set Secure
 * automatically based on the request scheme.
 */
final class Cookies
{
    public const CLIENT_JWT = 'ciq_client_jwt';
    public const ADMIN_JWT  = 'ciq_admin_jwt';
    public const CSRF       = 'ciq_csrf';

    public static function setJwt(string $name, string $jwt, int $ttlSeconds): void
    {
        self::set($name, $jwt, $ttlSeconds, true);
    }

    public static function clearJwt(string $name): void
    {
        self::set($name, '', -3600, true);
    }

    public static function setCsrf(string $token, int $ttlSeconds): void
    {
        // CSRF cookie must NOT be httpOnly so JS can read it and echo into a
        // header. SameSite=Lax keeps it from leaking on cross-site GETs.
        self::set(self::CSRF, $token, $ttlSeconds, false);
    }

    public static function readCookie(string $name): ?string
    {
        $v = $_COOKIE[$name] ?? null;
        if (!is_string($v) || $v === '') return null;
        return $v;
    }

    private static function set(string $name, string $value, int $ttlSeconds, bool $httpOnly): void
    {
        $secure = self::isHttps();
        $expires = $ttlSeconds > 0 ? time() + $ttlSeconds : 1;
        setcookie($name, $value, [
            'expires'  => $expires,
            'path'     => '/',
            'secure'   => $secure,
            'httponly' => $httpOnly,
            'samesite' => 'Lax',
        ]);
    }

    private static function isHttps(): bool
    {
        if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') return true;
        if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')   return true;
        return false;
    }
}
