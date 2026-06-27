<?php
declare(strict_types=1);

namespace CIQ\Lib;

use CIQ\Db;
use CIQ\Ulid;

/**
 * Evaluates client price-alert preferences and creates in-app notifications.
 */
final class PriceAlerts
{
    private const COINGECKO_IDS = [
        'BTC' => 'bitcoin', 'ETH' => 'ethereum', 'BNB' => 'binancecoin',
        'SOL' => 'solana', 'XRP' => 'ripple', 'ADA' => 'cardano',
        'DOGE' => 'dogecoin', 'AVAX' => 'avalanche-2', 'DOT' => 'polkadot',
        'LINK' => 'chainlink', 'UNI' => 'uniswap',
    ];

    /** Minimum % move since last stored price before alerting. */
    private const THRESHOLD_PCT = 2.0;

    /** Cooldown between alerts for the same user/asset (seconds). */
    private const COOLDOWN_SEC = 3600;

    public static function evaluateForUser(string $userId, array $prefs): void
    {
        $enabled = self::isEnabled($prefs);
        if (!$enabled) {
            return;
        }

        $asset = strtoupper(trim((string)($prefs['priceAlertAsset'] ?? 'BTC')));
        if ($asset === '') {
            $asset = 'BTC';
        }

        $cgId = self::COINGECKO_IDS[$asset] ?? null;
        if (!$cgId) {
            return;
        }

        $price = self::fetchUsdPrice($cgId);
        if ($price === null || $price <= 0) {
            return;
        }

        $last = (float)($prefs['priceAlertLastPrice'] ?? 0);
        $lastAlertAt = (string)($prefs['priceAlertLastNotifiedAt'] ?? '');

        if ($last > 0) {
            $pct = abs(($price - $last) / $last) * 100;
            if ($pct < self::THRESHOLD_PCT) {
                self::touchLastPrice($userId, $prefs, $price);
                return;
            }
            if ($lastAlertAt !== '') {
                $ts = strtotime($lastAlertAt);
                if ($ts && (time() - $ts) < self::COOLDOWN_SEC) {
                    self::touchLastPrice($userId, $prefs, $price);
                    return;
                }
            }
        }

        $dir = ($last > 0 && $price > $last) ? 'up' : (($last > 0 && $price < $last) ? 'down' : 'moved');
        $msg = sprintf(
            'Price alert: %s is %s at $%s%s.',
            $asset,
            $dir === 'up' ? 'up' : ($dir === 'down' ? 'down' : 'now'),
            number_format($price, $price >= 100 ? 2 : 4),
            $last > 0 ? sprintf(' (%.2f%% from $%s)', abs(($price - $last) / $last) * 100, number_format($last, 2)) : ''
        );

        self::insertNotification($userId, $msg);
        self::touchLastPrice($userId, $prefs, $price, true);
    }

    private static function isEnabled(array $prefs): bool
    {
        if (!empty($prefs['notificationSettings']) && is_array($prefs['notificationSettings'])) {
            $n = $prefs['notificationSettings'];
            if (isset($n['priceAlerts']) && $n['priceAlerts'] === false) {
                return false;
            }
        }
        if (isset($prefs['priceAlertEnabled']) && $prefs['priceAlertEnabled'] === false) {
            return false;
        }
        if (isset($prefs['priceAlerts']) && $prefs['priceAlerts'] === false) {
            return false;
        }
        return !empty($prefs['priceAlertEnabled'])
            || !empty($prefs['priceAlerts'])
            || (!empty($prefs['notificationSettings']['priceAlerts']));
    }

    private static function fetchUsdPrice(string $cgId): ?float
    {
        $url = 'https://api.coingecko.com/api/v3/simple/price?ids='
            . urlencode($cgId) . '&vs_currencies=usd';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 6,
            CURLOPT_USERAGENT      => 'ChainIQ-Wallet/1.0',
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);
        $raw = curl_exec($ch);
        curl_close($ch);
        if ($raw === false) {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || !isset($data[$cgId]['usd'])) {
            return null;
        }
        return (float)$data[$cgId]['usd'];
    }

    private static function insertNotification(string $userId, string $message): void
    {
        $pdo = Db::pdo();
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $pdo->prepare(
            'INSERT INTO notifications (id, user_id, kind, message, read_at, created_at)
             VALUES (:id, :uid, :kind, :msg, NULL, :ts)'
        )->execute([
            ':id'   => Ulid::generate(),
            ':uid'  => $userId,
            ':kind' => 'price_alert',
            ':msg'  => $message,
            ':ts'   => $now,
        ]);
    }

    private static function touchLastPrice(string $userId, array $prefs, float $price, bool $notified = false): void
    {
        $prefs['priceAlertLastPrice'] = $price;
        if ($notified) {
            $prefs['priceAlertLastNotifiedAt'] = gmdate('Y-m-d\TH:i:s\Z');
        }
        $encoded = json_encode($prefs, JSON_UNESCAPED_SLASHES);
        if ($encoded === false) {
            return;
        }
        $now = gmdate('Y-m-d\TH:i:s\Z');
        Db::pdo()->prepare(
            'INSERT INTO user_preferences (user_id, value, updated_at)
                  VALUES (:uid, :val, :ts)
             ON CONFLICT(user_id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
        )->execute([':uid' => $userId, ':val' => $encoded, ':ts' => $now]);
    }
}
