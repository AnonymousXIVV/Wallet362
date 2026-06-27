---
name: Market stale-while-revalidate
description: crypto, tradfi, and sparklines routes now use stale-while-revalidate so they never block a PHP worker on external API calls after the first request.
---

## The rule
All three market cache routes (crypto.php, tradfi.php, crypto_sparklines.php) serve any existing cache file immediately — even if stale — and spawn `api/src/Jobs/bg_refresh.php` via `exec('... &')` to refetch in the background.

**Why:** External API calls (CryptoCompare 8–18s, Yahoo Finance 5s) previously blocked the PHP worker for the full duration. With 4 workers this starved the server. Even with 10 workers, 3 slow concurrent requests on cold cache reduced available workers to 7.

**How to apply:**
- Pattern: `$cacheAge = is_file($cacheFile) ? (time()-filemtime($cacheFile)) : PHP_INT_MAX;`
- If cache exists and `!$forceFresh`: serve immediately. If stale: check/create `.lock` file (120s guard), `exec(PHP_BINARY . ' ' . bg_refresh.php . ' ' . $bgUrl . ' ' . $lockFile . ' > /dev/null 2>&1 &')`.
- `$forceFresh = ($_GET['fresh'] ?? '') === '1'` bypasses cache for background worker calls.
- Lock file at `$cacheFile . '.lock'` prevents concurrent refresh storms. bg_refresh.php deletes it on finish.
- bg_refresh.php is at `CIQ_API_ROOT . '/src/Jobs/bg_refresh.php'` — takes URL and lock file as argv.
- On truly cold cache (no file at all): falls through to synchronous fetch (unavoidable first time).

## Confirmed working
Stale request: 0.047s (X-Cache: STALE). Background refresh spawns, lock cleaned up. No worker blocked.
