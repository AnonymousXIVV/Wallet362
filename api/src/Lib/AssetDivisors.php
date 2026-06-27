<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Minor-unit divisors for balance and withdrawal amounts (single source of truth).
 */
final class AssetDivisors
{
    /** @var array<string,int> */
    private const DIVISORS = [
        'BTC'  => 100_000_000,
        'ETH'  => 1_000_000_000,
        'USDT' => 100,
        'USD'  => 100,
        'CARD' => 100,
    ];

    public static function forAsset(string $asset): int
    {
        $key = strtoupper(trim($asset));
        return self::DIVISORS[$key] ?? 100;
    }

    public static function displayAmount(int $amountMinor, string $asset): string
    {
        $div = self::forAsset($asset);
        return rtrim(rtrim(number_format($amountMinor / $div, 8, '.', ''), '0'), '.');
    }
}
