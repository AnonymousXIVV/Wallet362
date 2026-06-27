<?php
declare(strict_types=1);

namespace CIQ;

/**
 * Thin wrapper around ip-api.com (free tier, no key, 45 req/min).
 * Results are cached on disk for 24 hours so repeated logins from the
 * same IP never hit the upstream more than once per day.
 */
final class GeoIp
{
    private const TTL = 86400; // 24 hours

    /**
     * @return array{country:string,country_code:string,city:string,region:string,lat:float,lon:float}
     */
    public static function lookup(string $ip): array
    {
        $empty = ['country' => '', 'country_code' => '', 'city' => '', 'region' => '', 'lat' => 0.0, 'lon' => 0.0];

        // Skip private / loopback ranges — no point calling the API.
        if (self::isPrivate($ip)) {
            return array_merge($empty, ['country' => 'Local', 'country_code' => 'XX']);
        }

        $cacheDir  = CIQ_STORAGE . '/cache/geoip';
        $cacheFile = $cacheDir . '/' . md5($ip) . '.json';

        if (!is_dir($cacheDir)) {
            @mkdir($cacheDir, 0775, true);
        }

        if (is_file($cacheFile) && (time() - filemtime($cacheFile)) < self::TTL) {
            $cached = @file_get_contents($cacheFile);
            if ($cached !== false) {
                $data = json_decode($cached, true);
                if (is_array($data)) return $data;
            }
        }

        $url = 'http://ip-api.com/json/' . rawurlencode($ip)
             . '?fields=country,countryCode,city,regionName,lat,lon,status';

        $ctx = stream_context_create(['http' => [
            'method'  => 'GET',
            'timeout' => 3,
            'header'  => "User-Agent: ChainIQ/1.0\r\n",
        ]]);

        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) return $empty;

        $d = json_decode($raw, true);
        if (!is_array($d) || ($d['status'] ?? '') !== 'success') return $empty;

        $result = [
            'country'      => (string)($d['country']     ?? ''),
            'country_code' => strtoupper((string)($d['countryCode'] ?? '')),
            'city'         => (string)($d['city']        ?? ''),
            'region'       => (string)($d['regionName']  ?? ''),
            'lat'          => (float)($d['lat']           ?? 0),
            'lon'          => (float)($d['lon']           ?? 0),
        ];

        @file_put_contents($cacheFile, json_encode($result));
        return $result;
    }

    /**
     * Returns an empty geo result without making any network call.
     * Use when a non-blocking fallback is needed.
     *
     * @return array{country:string,country_code:string,city:string,region:string,lat:float,lon:float}
     */
    public static function empty(): array
    {
        return ['country' => '', 'country_code' => '', 'city' => '', 'region' => '', 'lat' => 0.0, 'lon' => 0.0];
    }

    private static function isPrivate(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
    }
}
