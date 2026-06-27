<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Fetches public market data with Binance Vision fallback.
 */
final class MarketData
{
    /** @return array{asks: array, bids: array}|null */
    public static function binanceDepth(string $symbol, int $limit): ?array
    {
        $hosts = [
            'https://data-api.binance.vision/api/v3/depth',
            'https://api.binance.com/api/v3/depth',
        ];
        foreach ($hosts as $base) {
            $url = $base . '?' . http_build_query(['symbol' => $symbol, 'limit' => $limit]);
            $raw = self::curlGet($url);
            if ($raw === null) {
                continue;
            }
            $data = json_decode($raw, true);
            if (!is_array($data)) {
                continue;
            }
            $asks = [];
            $bids = [];
            foreach (($data['asks'] ?? []) as $row) {
                if (!is_array($row) || count($row) < 2) {
                    continue;
                }
                $asks[] = ['price' => (float)$row[0], 'size' => (float)$row[1]];
            }
            foreach (($data['bids'] ?? []) as $row) {
                if (!is_array($row) || count($row) < 2) {
                    continue;
                }
                $bids[] = ['price' => (float)$row[0], 'size' => (float)$row[1]];
            }
            if ($asks || $bids) {
                return ['asks' => $asks, 'bids' => $bids];
            }
        }
        return null;
    }

    /** @return list<array{price: float, size: float, isBuy: bool, time: string}> */
    public static function binanceRecentTrades(string $symbol, int $limit): array
    {
        $hosts = [
            'https://data-api.binance.vision/api/v3/trades',
            'https://api.binance.com/api/v3/trades',
        ];
        foreach ($hosts as $base) {
            $url = $base . '?' . http_build_query(['symbol' => $symbol, 'limit' => $limit]);
            $raw = self::curlGet($url);
            if ($raw === null) {
                continue;
            }
            $rows = json_decode($raw, true);
            if (!is_array($rows)) {
                continue;
            }
            $trades = [];
            foreach ($rows as $t) {
                if (!is_array($t)) {
                    continue;
                }
                $ts = isset($t['time']) ? (int)$t['time'] : 0;
                $trades[] = [
                    'price' => isset($t['price']) ? (float)$t['price'] : 0,
                    'size'  => isset($t['qty']) ? (float)$t['qty'] : 0,
                    'isBuy' => isset($t['isBuyerMaker']) ? !(bool)$t['isBuyerMaker'] : true,
                    'time'  => $ts > 0 ? gmdate('H:i:s', (int)($ts / 1000)) : gmdate('H:i:s'),
                ];
            }
            if ($trades) {
                return $trades;
            }
        }
        return [];
    }

    private static function curlGet(string $url): ?string
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 10,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_USERAGENT      => 'ChainIQ-Wallet/1.0',
            // Windows dev PHP often lacks a CA bundle; public market endpoints only.
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);
        $raw  = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($raw === false || $code !== 200) {
            return null;
        }
        return $raw;
    }
}
