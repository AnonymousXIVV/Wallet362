<?php
declare(strict_types=1);

/**
 * GET /api/market/news?limit=12
 *
 * Server-side proxy for CoinGecko's free public news endpoint. The browser
 * cannot call it directly (CORS), so we fetch + normalise + cache here.
 * Public endpoint — no auth required, rate-limited indirectly by the disk
 * cache (5 min TTL).
 *
 * 200: { items: [ { id, title, url, source, published_at, image } ],
 *        cached_at, source: "coingecko" }
 * 502: upstream unavailable AND no cached fallback present
 */

$limit = (int)($_GET['limit'] ?? 12);
if ($limit < 1)  $limit = 1;
if ($limit > 30) $limit = 30;

$cacheDir  = CIQ_STORAGE . '/cache';
$cacheFile = $cacheDir . '/news_v1.json';
$cacheTtl  = 5 * 60; // 5 minutes

if (!is_dir($cacheDir)) {
    @mkdir($cacheDir, 0775, true);
}

if (is_file($cacheFile) && (time() - filemtime($cacheFile)) < $cacheTtl) {
    $cached = @file_get_contents($cacheFile);
    if ($cached !== false) {
        $payload = json_decode($cached, true);
        if (is_array($payload) && !empty($payload['items'])) {
            $payload['items'] = array_slice($payload['items'], 0, $limit);
            header('Content-Type: application/json');
            header('X-Cache: HIT');
            echo json_encode($payload);
            return;
        }
    }
}

$ch = curl_init('https://api.coingecko.com/api/v3/news?page=1');
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT        => 8,
    CURLOPT_CONNECTTIMEOUT => 4,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_HTTPHEADER     => [
        'Accept: application/json',
        'User-Agent: ChainIQ/1.0 (+server)',
    ],
]);
$raw  = curl_exec($ch);
$code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

if ($raw === false || $code >= 400) {
    if (is_file($cacheFile)) {
        $stale = @file_get_contents($cacheFile);
        if ($stale !== false) {
            $payload = json_decode($stale, true);
            if (is_array($payload) && !empty($payload['items'])) {
                $payload['items'] = array_slice($payload['items'], 0, $limit);
                header('Content-Type: application/json');
                header('X-Cache: STALE');
                echo json_encode($payload);
                return;
            }
        }
    }
    ciq_error('bad_gateway', 'News upstream unavailable', 502);
}

$decoded = json_decode($raw, true);
$articles = is_array($decoded) && isset($decoded['data']) && is_array($decoded['data'])
    ? $decoded['data']
    : [];

$items = [];
foreach ($articles as $a) {
    if (!is_array($a)) continue;
    $items[] = [
        'id'           => $a['id'] ?? null,
        'title'        => $a['title'] ?? '',
        'url'          => $a['url'] ?? '',
        'source'       => $a['news_site'] ?? ($a['author'] ?? 'Crypto News'),
        'published_at' => isset($a['created_at']) ? (int)$a['created_at']
                       : (isset($a['crawled_at']) ? (int)$a['crawled_at'] : null),
        'image'        => $a['thumb_2x'] ?? null,
    ];
}

$out = [
    'items'     => $items,
    'source'    => 'coingecko',
    'cached_at' => gmdate('Y-m-d\TH:i:s\Z'),
];

@file_put_contents($cacheFile, json_encode($out));

$out['items'] = array_slice($out['items'], 0, $limit);

header('Content-Type: application/json');
header('X-Cache: MISS');
echo json_encode($out);
