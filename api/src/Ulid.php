<?php
declare(strict_types=1);

namespace CIQ;

/**
 * Crockford-base32 ULID (26 chars, lexicographically sortable, time-prefixed).
 * Used as the primary key for every table per ARCHITECTURE.md.
 */
final class Ulid
{
    private const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    public static function generate(): string
    {
        $timeMs = (int) (microtime(true) * 1000);

        // 10-char timestamp (48 bits)
        $time = '';
        for ($i = 9; $i >= 0; $i--) {
            $time .= self::ALPHABET[$timeMs % 32];
            $timeMs = intdiv($timeMs, 32);
        }
        $time = strrev($time);

        // 16-char randomness (80 bits)
        $rand = '';
        for ($i = 0; $i < 16; $i++) {
            $rand .= self::ALPHABET[random_int(0, 31)];
        }

        return $time . $rand;
    }
}
