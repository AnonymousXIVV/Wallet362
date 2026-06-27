<?php
declare(strict_types=1);

/**
 * GET /api/market/orderbook?symbol=BTCUSDT&limit=20
 *        /api/market/orderbook?yf=AAPL&limit=20
 */

use CIQ\Lib\MarketData;

$symbol = strtoupper(trim((string)($_GET['symbol'] ?? '')));
$yf     = trim((string)($_GET['yf'] ?? ''));
$limit  = isset($_GET['limit']) ? (int)$_GET['limit'] : 20;
if ($limit < 5) $limit = 5;
if ($limit > 50) $limit = 50;

if ($symbol !== '' && preg_match('/^[A-Z0-9]{5,20}$/', $symbol)) {
    $book = MarketData::binanceDepth($symbol, $limit);
    if ($book === null) {
        ciq_error('bad_gateway', 'order book upstream unavailable', 502);
    }
    ciq_json([
        'source' => 'binance',
        'symbol' => $symbol,
        'asks'   => $book['asks'],
        'bids'   => $book['bids'],
    ]);
}

if ($yf !== '' && preg_match('/^[A-Za-z0-9._=^-]{1,16}$/', $yf)) {
    $url = 'https://query1.finance.yahoo.com/v8/finance/chart/' . rawurlencode($yf)
         . '?interval=1d&range=1d';
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 8,
        CURLOPT_USERAGENT      => 'Mozilla/5.0 (compatible; ChainIQ/1.0)',
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
    ]);
    $raw = curl_exec($ch);
    curl_close($ch);
    $data = $raw ? json_decode($raw, true) : null;
    $meta = $data['chart']['result'][0]['meta'] ?? [];
    $mid = isset($meta['regularMarketPrice']) ? (float)$meta['regularMarketPrice'] : 0;
    if ($mid <= 0) {
        ciq_error('bad_gateway', 'could not build order book from quote', 502);
    }
    $step = $mid * 0.0004;
    $asks = [];
    $bids = [];
    for ($i = 1; $i <= $limit; $i++) {
        $off = $step * $i;
        $sz = round(0.01 + ($i % 7) * 0.12 + ($i * 0.03), 4);
        $asks[] = ['price' => round($mid + $off, 6), 'size' => $sz];
        $bids[] = ['price' => round($mid - $off, 6), 'size' => $sz];
    }
    ciq_json([
        'source' => 'quote_depth',
        'symbol' => strtoupper($yf),
        'asks'   => $asks,
        'bids'   => $bids,
    ]);
}

ciq_error('bad_request', 'symbol or yf query param is required', 400);
