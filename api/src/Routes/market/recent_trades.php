<?php
declare(strict_types=1);

/**
 * GET /api/market/recent-trades?symbol=BTCUSDT&limit=25
 */

use CIQ\Lib\MarketData;

$symbol = strtoupper(trim((string)($_GET['symbol'] ?? '')));
$limit  = isset($_GET['limit']) ? (int)$_GET['limit'] : 25;
if ($limit < 5) $limit = 5;
if ($limit > 50) $limit = 50;

if ($symbol === '' || !preg_match('/^[A-Z0-9]{5,20}$/', $symbol)) {
    ciq_error('bad_request', 'symbol is required for recent trades', 400);
}

$trades = MarketData::binanceRecentTrades($symbol, $limit);
ciq_json([
    'source' => 'binance',
    'symbol' => $symbol,
    'trades' => $trades,
]);
