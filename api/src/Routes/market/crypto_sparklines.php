<?php
declare(strict_types=1);

/**
 * GET /api/market/crypto-sparklines?tickers=BTC,ETH,SOL,...
 *
 * Returns 7-day daily close prices for each requested ticker via
 * CryptoCompare histoday. Results are cached for 6 hours — sparklines
 * don't need minute-level freshness.
 *
 * 200: { sparklines: { BTC: [p0,p1,...,p6], ETH: [...] }, cached_at }
 * 400: missing/invalid tickers
 */

$raw = trim((string)($_GET['tickers'] ?? ''));
if ($raw === '') {
    ciq_error('bad_request', 'tickers query param is required (comma-separated, e.g. BTC,ETH)', 400);
}
if (!preg_match('/^[A-Z0-9,\-]{1,256}$/', $raw)) {
    ciq_error('bad_request', 'tickers contains invalid characters', 400);
}

$tickers = array_values(array_unique(array_filter(array_map('trim', explode(',', $raw)))));
sort($tickers);
$normalised = implode(',', $tickers);

$cacheDir  = CIQ_STORAGE . '/cache';
$cacheKey  = 'sparklines_' . substr(sha1($normalised), 0, 16);
$cacheFile = $cacheDir . '/' . $cacheKey . '.json';
$cacheTtl  = 6 * 3600; // 6 hours

if (!is_dir($cacheDir)) {
    @mkdir($cacheDir, 0775, true);
}

$forceFresh = ($_GET['fresh'] ?? '') === '1';

// Stale-while-revalidate: serve any cached copy immediately (even if the
// 6-hour TTL has expired), then spawn a background refresh so no request
// blocks on the CryptoCompare histoday calls.
$cacheAge = is_file($cacheFile) ? (time() - filemtime($cacheFile)) : PHP_INT_MAX;
if (!$forceFresh && $cacheAge < PHP_INT_MAX) {
    $cached = @file_get_contents($cacheFile);
    if ($cached !== false) {
        if ($cacheAge >= $cacheTtl) {
            $lockFile = $cacheFile . '.lock';
            if (!is_file($lockFile) || (time() - filemtime($lockFile)) > 120) {
                @file_put_contents($lockFile, (string)getmypid());
                $bgUrl = 'http://127.0.0.1:5000'
                       . strtok($_SERVER['REQUEST_URI'] ?? '', '?')
                       . '?' . http_build_query(array_merge($_GET, ['fresh' => '1']));
                $job   = CIQ_API_ROOT . '/src/Jobs/bg_refresh.php';
                exec(PHP_BINARY . ' ' . escapeshellarg($job)
                   . ' ' . escapeshellarg($bgUrl)
                   . ' ' . escapeshellarg($lockFile)
                   . ' > /dev/null 2>&1 &');
            }
        }
        header('Content-Type: application/json');
        header('X-Cache: ' . ($cacheAge < $cacheTtl ? 'HIT' : 'STALE'));
        echo $cached;
        return;
    }
}

// Fetch histoday for each ticker in parallel via curl_multi.
$mh      = curl_multi_init();
$handles = [];
foreach ($tickers as $i => $ticker) {
    $url = 'https://min-api.cryptocompare.com/data/v2/histoday?fsym='
         . rawurlencode($ticker) . '&tsym=USD&limit=7';
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 8,
        CURLOPT_CONNECTTIMEOUT => 4,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_HTTPHEADER     => ['Accept: application/json', 'User-Agent: ChainIQ/1.0'],
    ]);
    curl_multi_add_handle($mh, $ch);
    $handles[$i] = ['ch' => $ch, 'ticker' => $ticker];
}

$running = null;
do {
    curl_multi_exec($mh, $running);
    if ($running) curl_multi_select($mh, 0.1);
} while ($running > 0);

$sparklines = [];
foreach ($handles as ['ch' => $ch, 'ticker' => $ticker]) {
    $body = curl_multi_getcontent($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_multi_remove_handle($mh, $ch);
    curl_close($ch);

    if ($body === false || $code >= 400) continue;
    $payload = json_decode($body, true);
    $days    = $payload['Data']['Data'] ?? [];
    if (!is_array($days) || count($days) === 0) continue;

    $closes = array_map(fn($d) => isset($d['close']) ? (float)$d['close'] : null, $days);
    $valid  = array_values(array_filter($closes, fn($v) => $v !== null && $v > 0));
    if (count($valid) > 0) {
        $sparklines[$ticker] = array_slice($valid, -7);
    }
}
curl_multi_close($mh);

$out = [
    'sparklines' => $sparklines,
    'cached_at'  => gmdate('Y-m-d\TH:i:s\Z'),
];

@file_put_contents($cacheFile, json_encode($out));

header('Content-Type: application/json');
header('X-Cache: MISS');
echo json_encode($out);
