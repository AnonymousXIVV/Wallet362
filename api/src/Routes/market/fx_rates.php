<?php
declare(strict_types=1);

/**
 * GET /api/market/fx-rates
 *
 * Proxy Frankfurter exchange rates (server-side, no CORS issues).
 * Returns USD-based rates for EUR, GBP, CAD, AUD.
 * Cached in-process for 1 hour via APCu when available, otherwise
 * falls through to a hardcoded fallback so the endpoint never fails.
 */

$cacheKey = 'ciq_fx_rates';
$cached   = function_exists('apcu_fetch') ? apcu_fetch($cacheKey) : false;

if ($cached !== false) {
    header('Content-Type: application/json');
    header('X-FX-Cache: hit');
    echo $cached;
    exit;
}

$fallback = ['USD' => 1, 'EUR' => 0.92, 'GBP' => 0.79, 'CAD' => 1.36, 'AUD' => 1.55];

$ctx = stream_context_create([
    'http' => [
        'method'  => 'GET',
        'timeout' => 4,
        'header'  => "Accept: application/json\r\nUser-Agent: Chain-IQ/1.0\r\n",
    ],
]);

$raw = @file_get_contents('https://api.frankfurter.app/latest?from=USD&to=EUR,GBP,CAD,AUD', false, $ctx);
$rates = $fallback;

if ($raw !== false) {
    $data = json_decode($raw, true);
    if (isset($data['rates']) && is_array($data['rates'])) {
        $rates = array_merge(['USD' => 1], $data['rates']);
    }
}

$body = json_encode(['rates' => $rates], JSON_UNESCAPED_SLASHES);

if (function_exists('apcu_store')) {
    apcu_store($cacheKey, $body, 3600);
}

header('Content-Type: application/json');
header('X-FX-Cache: miss');
echo $body;
