<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Asset pricing for the trade endpoint.
 *
 * We pull live USD spot from CoinGecko and cache the result on disk for
 * 60 seconds so trade execution always uses real market prices but we
 * stay well under the upstream rate-limit. If the upstream is unreachable
 * we transparently fall back to the last cached value (any age) and, as a
 * last resort, to the static SEED table — that way the trade endpoint
 * never silently breaks just because CoinGecko hiccupped.
 *
 * `decimals` is the asset's INTEGER minor-unit scale on the wire (matches the
 * column scaling on `balances`):
 *   USD  → cents          (1 USD = 1e2 minor)
 *   BTC  → satoshis       (1 BTC = 1e8 minor)
 *   ETH  → gwei           (1 ETH = 1e9 minor — fits in INTEGER)
 *   USDT → minor          (1 USDT = 1e2 minor)
 */
final class Pricing
{
    /**
     * Decimal scale per asset (constant, never queried from the network).
     * @var array<string,int>
     */
    private const DECIMALS = [
        'USD'  => 2,
        'BTC'  => 8,
        'ETH'  => 9,
        'USDT' => 2,
    ];

    /**
     * Fallback USD prices used only when CoinGecko AND the cache are both
     * unavailable. Updated occasionally so the fallback isn't completely
     * out-of-date if it ever fires.
     * @var array<string,float>
     */
    private const SEED = [
        'USD'  => 1.00,
        'BTC'  => 67250.00,
        'ETH'  => 3520.18,
        'USDT' => 1.00,
    ];

    /** Asset → CoinGecko id. USD is excluded — it's always 1. */
    private const COINGECKO_IDS = [
        'BTC'  => 'bitcoin',
        'ETH'  => 'ethereum',
        'USDT' => 'tether',
    ];

    /** Assets that the trade endpoint will accept on either side of a swap. */
    public const TRADABLE = ['USD', 'BTC', 'ETH', 'USDT'];

    /** Cache TTL for the live price snapshot, in seconds. */
    private const CACHE_TTL = 60;

    /**
     * Process-local memo so multiple convertMinor() calls in one request
     * don't each re-read the cache file.
     * @var array<string,float>|null
     */
    private static ?array $memo = null;

    /** True if the given ticker is in our supported set. */
    public static function isSupported(string $asset): bool
    {
        return isset(self::DECIMALS[strtoupper($asset)]);
    }

    /** Decimal scale of the asset's minor-unit storage. */
    public static function decimals(string $asset): int
    {
        $key = strtoupper($asset);
        if (!isset(self::DECIMALS[$key])) {
            throw new \InvalidArgumentException("unsupported asset: $asset");
        }
        return self::DECIMALS[$key];
    }

    /** Live USD spot for one whole unit of `asset`. */
    public static function usdPrice(string $asset): float
    {
        $key    = strtoupper($asset);
        $prices = self::loadPrices();
        if (!isset($prices[$key])) {
            throw new \InvalidArgumentException("unsupported asset: $asset");
        }
        return $prices[$key];
    }

    /**
     * Convert `amountMinor` of `fromAsset` into the equivalent integer
     * minor-unit amount of `toAsset` using the live USD price as the bridge.
     * Returns the result rounded *down* (truncation) so a chain of round-trip
     * conversions can never mint value.
     *
     * Returns 0 when the input is too small to be representable in the target
     * unit (e.g. 1 satoshi → "X" cents where X rounds to zero); the route is
     * expected to surface this as a user-facing 422.
     */
    public static function convertMinor(int $amountMinor, string $fromAsset, string $toAsset): int
    {
        if ($amountMinor < 0) {
            throw new \InvalidArgumentException('amount must be non-negative');
        }
        $fromWhole = $amountMinor / pow(10, self::decimals($fromAsset));
        $usd       = $fromWhole * self::usdPrice($fromAsset);
        $toWhole   = $usd / self::usdPrice($toAsset);
        $toMinor   = $toWhole * pow(10, self::decimals($toAsset));
        return (int)floor($toMinor);
    }

    /**
     * Snapshot of the prices used for a single trade so the response can echo
     * the rate back to the client (useful for the UI's "you'll receive X"
     * confirmation step).
     *
     * @return array{
     *   from_asset:string, to_asset:string,
     *   from_price_usd:float, to_price_usd:float,
     *   rate:float
     * }
     */
    public static function snapshot(string $fromAsset, string $toAsset): array
    {
        $from = strtoupper($fromAsset);
        $to   = strtoupper($toAsset);
        $fp   = self::usdPrice($from);
        $tp   = self::usdPrice($to);
        return [
            'from_asset'     => $from,
            'to_asset'       => $to,
            'from_price_usd' => $fp,
            'to_price_usd'   => $tp,
            'rate'           => $tp > 0 ? ($fp / $tp) : 0.0,
        ];
    }

    /**
     * Map an asset ticker to the column name on the `balances` table.
     * Centralised so handlers can't drift from the schema's column naming.
     * CARD is intentionally excluded — the card_minor balance is admin-managed
     * (top-ups via balance_inject), not user-tradable.
     */
    public static function balanceColumn(string $asset): string
    {
        return match (strtoupper($asset)) {
            'USD'  => 'fiat_minor',
            'BTC'  => 'btc_sat',
            'ETH'  => 'eth_wei_e9',
            'USDT' => 'usdt_minor',
            'CARD' => 'card_minor',
            default => throw new \InvalidArgumentException("no balance column for asset: $asset"),
        };
    }

    // -----------------------------------------------------------------------
    // Internal: live-price loader with file cache + multi-tier fallback
    // -----------------------------------------------------------------------

    /**
     * Returns the current USD price map { USD: 1.0, BTC: ..., ETH: ..., USDT: ... }.
     * Cached in-process for the duration of the request.
     */
    private static function loadPrices(): array
    {
        if (self::$memo !== null) return self::$memo;

        $cacheDir  = CIQ_STORAGE . '/cache';
        $cacheFile = $cacheDir . '/pricing.json';

        if (!is_dir($cacheDir)) {
            @mkdir($cacheDir, 0775, true);
        }

        // Fresh cache → use as-is.
        if (is_file($cacheFile) && (time() - filemtime($cacheFile)) < self::CACHE_TTL) {
            $cached = @json_decode((string)@file_get_contents($cacheFile), true);
            if (is_array($cached) && isset($cached['BTC'], $cached['ETH'], $cached['USDT'])) {
                $cached['USD'] = 1.0;
                self::$memo = $cached;
                return self::$memo;
            }
        }

        // Stale or missing — try to refresh from CoinGecko.
        $live = self::fetchLive();
        if ($live !== null) {
            @file_put_contents($cacheFile, json_encode($live));
            $live['USD'] = 1.0;
            self::$memo  = $live;
            return self::$memo;
        }

        // Upstream failed — use any cached copy (even stale) before falling
        // back to the static seed.
        if (is_file($cacheFile)) {
            $stale = @json_decode((string)@file_get_contents($cacheFile), true);
            if (is_array($stale) && isset($stale['BTC'], $stale['ETH'], $stale['USDT'])) {
                $stale['USD'] = 1.0;
                self::$memo = $stale;
                return self::$memo;
            }
        }

        self::$memo = self::SEED;
        return self::$memo;
    }

    /**
     * Pull current USD prices for BTC/ETH/USDT from CoinGecko's free
     * `simple/price` endpoint. Returns null on any failure so the caller
     * can fall back gracefully.
     *
     * @return array<string,float>|null
     */
    private static function fetchLive(): ?array
    {
        if (!function_exists('curl_init')) return null;

        $ids = implode(',', array_values(self::COINGECKO_IDS));
        $url = 'https://api.coingecko.com/api/v3/simple/price'
             . '?ids=' . rawurlencode($ids)
             . '&vs_currencies=usd';

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 4,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_HTTPHEADER     => [
                'Accept: application/json',
                'User-Agent: ChainIQ/1.0 (+pricing)',
            ],
        ]);
        $raw  = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($raw === false || $code >= 400) return null;

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) return null;

        $out = [];
        foreach (self::COINGECKO_IDS as $ticker => $cgId) {
            $usd = $decoded[$cgId]['usd'] ?? null;
            if (!is_numeric($usd) || $usd <= 0) return null;
            $out[$ticker] = (float)$usd;
        }
        return $out;
    }
}
