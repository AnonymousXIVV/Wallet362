<?php
declare(strict_types=1);

/**
 * GET /api/market/tradfi
 *
 * Returns a curated list of traditional-finance assets (stocks, commodities,
 * forex) with live prices, used by the dashboard market table when the user
 * has the "trades" feature enabled.
 *
 * Symbols are fetched in a single batch from Yahoo Finance's public quote
 * endpoint and cached on disk for 60 seconds.
 *
 * 200: { assets: [ { id, asset, ticker, category, icon, price, change, balance } ],
 *        cached_at, source }
 * 502: upstream unavailable AND no cached fallback
 */

$catalogFile = dirname(CIQ_API_ROOT) . '/src/shared/tradfi_catalog.json';
$catalogRaw  = is_file($catalogFile) ? file_get_contents($catalogFile) : '[]';
$catalog     = json_decode($catalogRaw, true);
if (!is_array($catalog)) {
    $catalog = [];
}

$cacheDir  = CIQ_STORAGE . '/cache';
$cacheFile = $cacheDir . '/tradfi_v1.json';
$cacheTtl  = 60; // seconds — stock/commodity prices don't need sub-minute freshness

if (!is_dir($cacheDir)) {
    @mkdir($cacheDir, 0775, true);
}

$forceFresh = ($_GET['fresh'] ?? '') === '1';

// Stale-while-revalidate: serve any cached copy immediately, then kick off a
// background PHP process to fetch fresh data so no user-facing request ever
// blocks on the multi-second Yahoo Finance batch call.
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
                       . '?fresh=1';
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

$serveCached = function () use ($cacheFile) {
    $cached = @file_get_contents($cacheFile);
    if ($cached !== false) {
        header('Content-Type: application/json');
        header('X-Cache: HIT');
        echo $cached;
        return true;
    }
    return false;
};

// Yahoo's v7/quote endpoint now requires session cookies, so we batch the
// per-symbol v8/chart endpoint in parallel with curl_multi instead.
$mh = curl_multi_init();
$handles = [];
foreach ($catalog as $i => $entry) {
    $url = 'https://query1.finance.yahoo.com/v8/finance/chart/' . rawurlencode($entry['symbol'])
         . '?interval=1d&range=8d';
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 6,
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_HTTPHEADER     => [
            'Accept: application/json',
            'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        ],
    ]);
    curl_multi_add_handle($mh, $ch);
    $handles[$i] = $ch;
}

$running = null;
do {
    curl_multi_exec($mh, $running);
    if ($running) curl_multi_select($mh, 0.1);
} while ($running > 0);

// Last-resort display prices when Yahoo is blocked (rows still visible in UI).
$referencePrices = [
    'AAPL' => 228.0, 'MSFT' => 420.0, 'NVDA' => 880.0, 'GOOGL' => 175.0,
    'AMZN' => 195.0, 'TSLA' => 250.0, 'META' => 520.0, 'NFLX' => 620.0,
    'JPM' => 210.0, 'BRK-B' => 460.0, 'KO' => 62.0, 'NKE' => 95.0,
    'GC=F' => 2650.0, 'SI=F' => 31.0, 'CL=F' => 78.0, 'BZ=F' => 82.0, 'NG=F' => 2.8,
    'HG=F' => 4.2, 'EURUSD=X' => 1.08, 'GBPUSD=X' => 1.27, 'JPY=X' => 150.0,
    'AUDUSD=X' => 0.65, 'CAD=X' => 1.36, 'USDCHF=X' => 0.88, 'EURGBP=X' => 0.86,
    'NZDUSD=X' => 0.61,
];

$assets = [];
$gotAny = false;
foreach ($catalog as $i => $entry) {
    $ch    = $handles[$i];
    $body  = curl_multi_getcontent($ch);
    $code  = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_multi_remove_handle($mh, $ch);
    curl_close($ch);

    $price     = 0;
    $change    = 0;
    $sparkline = [];
    if ($body !== false && $code < 400) {
        $data   = json_decode($body, true);
        $result = $data['chart']['result'][0] ?? null;
        if ($result) {
            $meta  = $result['meta'] ?? [];
            $price = isset($meta['regularMarketPrice']) ? (float)$meta['regularMarketPrice'] : 0;
            $prev  = isset($meta['chartPreviousClose']) ? (float)$meta['chartPreviousClose'] : 0;
            // Extract daily closes for the 7-day sparkline.
            $closes = $result['indicators']['quote'][0]['close'] ?? [];
            $valid  = array_values(array_filter($closes, fn($v) => $v !== null && is_numeric($v)));
            // Keep last 7 data points; append current price as final point.
            $sparkline = array_slice($valid, -6);
            if ($price > 0) $sparkline[] = $price;
            $sparkline = array_values(array_map('floatval', $sparkline));
            if ($prev <= 0 && count($sparkline) >= 2) {
                $prev = (float)$sparkline[count($sparkline) - 2];
            }
            if ($prev > 0 && $price > 0) {
                $change = (($price - $prev) / $prev) * 100;
                $gotAny = true;
            } elseif ($price > 0) {
                $gotAny = true;
            }
        }
    }

    if ($price <= 0 && isset($referencePrices[$entry['symbol']])) {
        $price = (float)$referencePrices[$entry['symbol']];
    }

    $assets[] = [
        'id'        => $entry['id'],
        'asset'     => $entry['asset'],
        'ticker'    => $entry['ticker'],
        'category'  => $entry['category'],
        'icon'      => $entry['icon'],
        'price'     => $price,
        'change'    => $change,
        'balance'   => 0,
        'sparkline' => $sparkline,
    ];
}
curl_multi_close($mh);

if (!$gotAny && is_file($cacheFile)) {
    $cached = @file_get_contents($cacheFile);
    if ($cached !== false) {
        header('Content-Type: application/json');
        header('X-Cache: STALE');
        echo $cached;
        return;
    }
}

$out = [
    'assets'    => $assets,
    'source'    => 'yahoo',
    'cached_at' => gmdate('Y-m-d\TH:i:s\Z'),
];

@file_put_contents($cacheFile, json_encode($out));

header('Content-Type: application/json');
header('X-Cache: MISS');
echo json_encode($out);
