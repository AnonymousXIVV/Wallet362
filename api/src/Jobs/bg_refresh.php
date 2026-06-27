<?php
declare(strict_types=1);
/**
 * CLI background worker — spawned by market cache routes for stale-while-revalidate.
 *
 * Usage: php bg_refresh.php <url> <lock_file>
 *
 * Fetches <url> (which runs the same market route with ?fresh=1, causing it to
 * hit the external API and write the cache file), then removes <lock_file> so
 * the next stale request can trigger a fresh cycle.
 */

$url      = $argv[1] ?? '';
$lockFile = $argv[2] ?? '';

if ($url === '') {
    exit(1);
}

$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 30,
    CURLOPT_CONNECTTIMEOUT => 5,
    CURLOPT_FOLLOWLOCATION => false,
    CURLOPT_HTTPHEADER     => ['Accept: application/json'],
]);
@curl_exec($ch);
curl_close($ch);

if ($lockFile !== '' && is_file($lockFile)) {
    @unlink($lockFile);
}
