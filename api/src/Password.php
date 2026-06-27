<?php
declare(strict_types=1);

namespace CIQ;

/**
 * Password hashing wrapper.
 *
 * Always uses bcrypt (cost 12) for maximum compatibility with shared hosting
 * environments (e.g. Hostinger) where Argon2id may not be available.
 * bcrypt is universally supported by PHP 5.5+ and password_verify() is
 * constant-time regardless of algorithm, so security is not compromised.
 *
 * verify() is constant-time (delegates to PHP's password_verify).
 */
final class Password
{
    private const BCRYPT_COST = 12;

    public static function hash(string $plain): string
    {
        if ($plain === '') {
            throw new \InvalidArgumentException('password cannot be empty');
        }
        $hash = password_hash($plain, PASSWORD_BCRYPT, ['cost' => self::BCRYPT_COST]);
        if ($hash === false) {
            throw new \RuntimeException('password_hash failed');
        }
        return $hash;
    }

    public static function verify(string $plain, string $hash): bool
    {
        if ($plain === '' || $hash === '') {
            return false;
        }
        return password_verify($plain, $hash);
    }

    /** True if the stored hash should be re-hashed (cost or algo changed). */
    public static function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_BCRYPT, ['cost' => self::BCRYPT_COST]);
    }
}
