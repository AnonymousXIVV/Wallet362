<?php
declare(strict_types=1);

/**
 * GET /api/market/quote?symbol=AAPL
 *
 * Server-side proxy for non-crypto live quotes (stocks, forex, commodities).
 * The browser cannot call Yahoo Finance directly because of CORS; we fetch
 * here, normalise the payload, and cache the result on disk for 30 seconds
 * so a busy ticker page doesn't hammer the upstream.
 *
 * Public endpoint — no auth required (only returns public market data) but
 * it's rate-limited indirectly by the file cache.
 *
 * 200: { symbol, price, change, prev_close, high, low, volume, currency, source, cached_at }
 * 400: missing/invalid symbol
 * 502: upstream unavailable
 */

$symbol = trim((string)($_GET['symbol'] ?? ''));
if ($symbol === '' || !preg_match('/^[A-Za-z0-9._=^-]{1,16}$/', $symbol)) {
    ciq_error('bad_request', 'symbol is required (alphanumeric, max 16 chars)', 400);
}
$symbol = strtoupper($symbol);

$cacheDir  = CIQ_STORAGE . '/cache';
$cacheFile = $cacheDir . '/quote_' . preg_replace('/[^A-Za-z0-9_]/', '_', $symbol) . '.json';
$cacheTtl  = 30; // seconds

if (!is_dir($cacheDir)) {
    @mkdir($cacheDir, 0775, true);
}

// Serve from cache if fresh.
if (is_file($cacheFile) && (time() - filemtime($cacheFile)) < $cacheTtl) {
    $cached = @file_get_contents($cacheFile);
    if ($cached !== false) {
        header('Content-Type: application/json');
        header('X-Cache: HIT');
        echo $cached;
        return;
    }
}

// Fetch fresh from Yahoo Finance v8 chart endpoint (free, unauthenticated).
$url = 'https://query1.finance.yahoo.com/v8/finance/chart/' . rawurlencode($symbol)
     . '?interval=1d&range=2d';

$ch = curl_init($url);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 6,
    CURLOPT_CONNECTTIMEOUT => 3,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_HTTPHEADER     => [
        'Accept: application/json',
        'User-Agent: Mozilla/5.0 (compatible; ChainIQ/1.0)',
    ],
]);
$raw  = curl_exec($ch);
$code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

if ($raw === false || $code >= 400) {
    // If we have a stale cached copy, return it rather than 502.
    if (is_file($cacheFile)) {
        $stale = @file_get_contents($cacheFile);
        if ($stale !== false) {
            header('Content-Type: application/json');
            header('X-Cache: STALE');
            echo $stale;
            return;
        }
    }
    ciq_error('bad_gateway', 'upstream quote provider unavailable', 502);
}

$data = json_decode($raw, true);
$result = $data['chart']['result'][0] ?? null;
if (!$result) {
    ciq_error('bad_gateway', 'upstream returned no data for symbol', 502);
}

$meta  = $result['meta'] ?? [];
$price = isset($meta['regularMarketPrice']) ? (float)$meta['regularMarketPrice'] : null;
$prev  = isset($meta['chartPreviousClose']) ? (float)$meta['chartPreviousClose']
       : (isset($meta['previousClose']) ? (float)$meta['previousClose'] : null);
$high  = isset($meta['regularMarketDayHigh']) ? (float)$meta['regularMarketDayHigh'] : null;
$low   = isset($meta['regularMarketDayLow'])  ? (float)$meta['regularMarketDayLow']  : null;
$vol   = isset($meta['regularMarketVolume'])  ? (float)$meta['regularMarketVolume']  : null;
$cur   = $meta['currency'] ?? 'USD';

if ($price === null) {
    ciq_error('bad_gateway', 'upstream returned no price', 502);
}

$change = ($prev && $prev > 0) ? (($price - $prev) / $prev) * 100.0 : 0.0;

$out = [
    'symbol'     => $symbol,
    'price'      => $price,
    'change'     => $change,
    'prev_close' => $prev,
    'high'       => $high,
    'low'        => $low,
    'volume'     => $vol,
    'currency'   => $cur,
    'source'     => 'yahoo',
    'cached_at'  => gmdate('Y-m-d\TH:i:s\Z'),
];

@file_put_contents($cacheFile, json_encode($out));

header('Content-Type: application/json');
header('X-Cache: MISS');
echo json_encode($out);
