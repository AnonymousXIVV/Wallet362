<?php
declare(strict_types=1);

namespace CIQ\Lib;

use CIQ\Db;

/**
 * Sliding-window rate limiter backed by `rate_limit_hits`.
 *
 * Usage:
 *   RateLimit::check('client.login', 10, 60);   // 10 hits per IP per minute
 *
 * The bucket key defaults to the caller's IP. Pass a custom key when you want
 * per-user (e.g. by JWT subject) or per-email (e.g. password reset request)
 * limiting.
 *
 * On exceed: 429 with Retry-After header. Successful requests are still
 * recorded — failed ones get one extra row.
 */
final class RateLimit
{
    /**
     * @param string  $route       slug like 'client.login'
     * @param int     $maxHits     allowed hits within the window
     * @param int     $windowSecs  sliding window duration in seconds
     * @param ?string $key         bucket key (default ip:<remote_addr>)
     */
    public static function check(string $route, int $maxHits, int $windowSecs, ?string $key = null): void
    {
        if ($key === null) {
            $key = 'ip:' . self::remoteIp();
        }

        $pdo = Db::pdo();
        $cutoff = gmdate('Y-m-d\TH:i:s\Z', time() - $windowSecs);

        // Opportunistic GC — keep table tiny. Runs on every check, but the
        // index makes it cheap.
        $pdo->prepare(
            'DELETE FROM rate_limit_hits WHERE hit_at < :cutoff'
        )->execute([':cutoff' => gmdate('Y-m-d\TH:i:s\Z', time() - max($windowSecs * 4, 600))]);

        $count = $pdo->prepare(
            'SELECT COUNT(*) FROM rate_limit_hits
              WHERE bucket_key = :k AND route_slug = :r AND hit_at >= :since'
        );
        $count->execute([':k' => $key, ':r' => $route, ':since' => $cutoff]);
        $hits = (int)$count->fetchColumn();

        if ($hits >= $maxHits) {
            header('Retry-After: ' . (string)$windowSecs);
            ciq_error(
                'rate_limited',
                "too many $route requests; try again in {$windowSecs}s",
                429
            );
        }

        $pdo->prepare(
            'INSERT INTO rate_limit_hits (bucket_key, route_slug, hit_at)
             VALUES (:k, :r, :now)'
        )->execute([
            ':k'   => $key,
            ':r'   => $route,
            ':now' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }

    public static function remoteIp(): string
    {
        $fwd = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
        if (is_string($fwd) && $fwd !== '') {
            $first = trim(explode(',', $fwd)[0]);
            if ($first !== '') return $first;
        }
        return (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    }
}
