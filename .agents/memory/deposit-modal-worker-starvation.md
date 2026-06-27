---
name: Deposit modal worker starvation fix
description: Root cause and fix for "Unable to retrieve deposit address" error in the deposit modal
---

## Rule
The PHP built-in server needs ≥ 10 workers (`PHP_CLI_SERVER_WORKERS=10`) for this app because 4+ routes make blocking external HTTP calls simultaneously on every cold page load.

## Why
On cold cache, the dashboard fires these slow concurrent routes:
- `market/crypto` — up to 18s (CryptoCompare 8s + CoinGecko fallback 10s)
- `market/crypto-sparklines` — up to 8s (curl_multi for all tickers)
- `market/tradfi` — up to 5s (Yahoo Finance)
- `visitor_track` — up to 3s (ip-api.com GeoIP lookup)

With only 4 workers, ALL are blocked. The deposit address request (`/api/client/crypto/addresses`) queues behind them. The Replit proxy times it out, triggering the frontend `.catch()` → "Unable to retrieve deposit address."

## How to apply
1. Workflow command: `PHP_CLI_SERVER_WORKERS=10 php -c api/php.ini -S 0.0.0.0:5000 router.php`
2. `visitor_track.php`: skip cold GeoIP lookup — check `api/storage/cache/geoip/<md5>.json` exists first; if not, use `GeoIp::empty()` instead of a blocking `GeoIp::lookup()`.
3. `GeoIp::empty()` static method added to `api/src/GeoIp.php`.
