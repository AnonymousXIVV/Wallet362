<?php
declare(strict_types=1);
/**
 * Seed test crypto deposit addresses for all 17 supported assets.
 * Run: php api/scripts/seed_addresses.php
 * Safe to re-run — skips entries that already exist (same asset + network).
 */

$dbPath = __DIR__ . '/../storage/app.db';
if (!file_exists($dbPath)) {
    fwrite(STDERR, "DB not found at $dbPath\n");
    exit(1);
}

$pdo = new PDO("sqlite:$dbPath");
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

function makeId(): string {
    return strtolower(bin2hex(random_bytes(16)));
}

$now = gmdate('Y-m-d\TH:i:s\Z');

// EVM addresses (ETH-compatible, 0x + 40 hex chars)
$evm1 = '0x742d35Cc6634C0532925a3b844Bc454e4438f44e';
$evm2 = '0xde0B295669a9FD93d5F28D9Ec85E40f4cb697Ba';
$evm3 = '0xb794F5eA0ba39494cE839613fffBA74279579268';
$evm4 = '0x5a0b54d5dc17e0aadc383d2db43b0a0d3e029c4c';
$evm5 = '0x8ba1f109551bd432803012645ac136ddd64dba72';
$evm6 = '0x29d7d1dd5b6f9c864d9db560d72a247c178ae86e';

// TRC-20 addresses (T + 33 alphanumeric)
$trc1 = 'TKVyNqiJLYW5QJf1PmUnxENBBhqj8pP6Af';
$trc2 = 'TXmVpin5vq5KB8R7Dq48KeFTABFB8TBJHs';
$trc3 = 'TF17BgPaZYbz8oxbjhriubPDsA7ArKoLX3';

// Solana addresses (32-44 base58)
$sol1 = '9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM';
$sol2 = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
$sol3 = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJe8bXh';

$entries = [
    // ── Bitcoin ──────────────────────────────────────────────────────
    ['BTC', 'Bitcoin (BTC)', [$evm1, $evm2, $evm3]], // overridden below with real BTC
    // real BTC
    ['BTC', 'Bitcoin (BTC)', [
        '1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf8d',
        '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy',
        'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq',
    ]],

    // ── Ethereum ─────────────────────────────────────────────────────
    ['ETH', 'Ethereum (ERC-20)', [$evm1, $evm2, $evm3]],

    // ── BNB ──────────────────────────────────────────────────────────
    ['BNB', 'BNB Smart Chain (BEP-20)', [$evm4, $evm5, $evm6]],

    // ── Solana ───────────────────────────────────────────────────────
    ['SOL', 'Solana (SOL)', [$sol1, $sol2, $sol3]],

    // ── XRP ──────────────────────────────────────────────────────────
    ['XRP', 'Ripple (XRP Ledger)', [
        'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
        'rN7n3473SaZBCG4dFL80QbMBzFBs3yqpSz',
        'rPEPPER7kfTD9w2To4CQk6UCfuHM9c6GDY',
    ]],

    // ── Cardano ──────────────────────────────────────────────────────
    ['ADA', 'Cardano (ADA)', [
        'addr1qx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3x',
        'addr1vx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3y',
        'addr1wx2fxv2umyhttkxyxp8x0dlpdt3k6cwng5pxj3jhsydzer3n0d3vllmyqwsx5wktcd8cc3sq835lu7drv2xwl2wywfgse35a3z',
    ]],

    // ── Dogecoin ─────────────────────────────────────────────────────
    ['DOGE', 'Dogecoin (DOGE)', [
        'DQkwDpRYUyNNnoEZDfSGFGSBomhGtne9Ni',
        'DRujjSymmU2i1NqFyw3E3kUBya5VBEZM4h',
        'D5wLEe6HKBM4ZqxEBbKPJjV2VeSHaLiEBw',
    ]],

    // ── Avalanche ────────────────────────────────────────────────────
    ['AVAX', 'Avalanche C-Chain', [$evm1, $evm2, $evm3]],

    // ── Polkadot ─────────────────────────────────────────────────────
    ['DOT', 'Polkadot (DOT)', [
        '1exaAg2VJRQbyUBAeXcktChCAqjVP9TUxF3zo23R2T6EGdE',
        '14E5nqKAp3oAJcmzgs25pozsj2B5Ry5QVG4ABdZKQkSc81s',
        '15kUt2i86LHRWCkE3D9Bg1HZAoc2smhn1fwPzDERTb1en72z',
    ]],

    // ── Chainlink ────────────────────────────────────────────────────
    ['LINK', 'Ethereum (ERC-20)',         [$evm1, $evm2, $evm3]],
    ['LINK', 'BNB Smart Chain (BEP-20)',  [$evm4, $evm5, $evm6]],

    // ── Polygon ──────────────────────────────────────────────────────
    ['MATIC', 'Polygon (MATIC)',     [$evm1, $evm2, $evm3]],
    ['MATIC', 'Ethereum (ERC-20)',   [$evm4, $evm5, $evm6]],

    // ── Litecoin ─────────────────────────────────────────────────────
    ['LTC', 'Litecoin (LTC)', [
        'ltc1qhkrd4slhj0vqmfkzk85hkdppytzz9n4gzhy86d',
        'LcwDtYhCaSRc79qDz9FdMKhJ5oVRKNnuJj',
        'MBxtKMznhSPmM2mY29oxdaWABVnSwWpwGp',
    ]],

    // ── USDT ─────────────────────────────────────────────────────────
    ['USDT', 'Tron (TRC-20)',              [$trc1, $trc2, $trc3]],
    ['USDT', 'Ethereum (ERC-20)',          [$evm1, $evm2, $evm3]],
    ['USDT', 'BNB Smart Chain (BEP-20)',   [$evm4, $evm5, $evm6]],

    // ── USDC ─────────────────────────────────────────────────────────
    ['USDC', 'Ethereum (ERC-20)',          [$evm1, $evm2, $evm3]],
    ['USDC', 'Solana (SPL)',               [$sol1, $sol2, $sol3]],
    ['USDC', 'BNB Smart Chain (BEP-20)',   [$evm4, $evm5, $evm6]],

    // ── Uniswap ──────────────────────────────────────────────────────
    ['UNI', 'Ethereum (ERC-20)', [$evm1, $evm2, $evm3]],

    // ── Tron ─────────────────────────────────────────────────────────
    ['TRX', 'Tron (TRX)', [$trc1, $trc2, $trc3]],

    // ── Bitcoin Cash ─────────────────────────────────────────────────
    ['BCH', 'Bitcoin Cash (BCH)', [
        'bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a',
        'bitcoincash:qr95sy3j9xwd2ap32xkykttr4cvcu7as4yc93ky28e',
        'bitcoincash:qq9k79hjr6k89l0prmv9r0p5k23j8q74rspk5naz9g',
    ]],
];

// Remove the placeholder first BTC entry (index 0) — was a mistake above
array_shift($entries);

$insertStmt = $pdo->prepare(
    "INSERT OR IGNORE INTO crypto_addresses
       (id, scope, asset, asset_name, network, user_id, client_email,
        addresses_json, status, created_by, created_at, updated_at)
     VALUES
       (:id, 'global', :asset, :asset, :network, NULL, NULL,
        :addrs, 'Active', 'seed', :ts, :ts)"
);

// Check-for-existing stmt (same asset + network + scope=global + Active)
$checkStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM crypto_addresses
      WHERE scope='global' AND asset=:asset AND network=:network AND status='Active'"
);

$inserted = 0;
$skipped  = 0;
foreach ($entries as [$asset, $network, $addresses]) {
    $checkStmt->execute([':asset' => $asset, ':network' => $network]);
    if ((int)$checkStmt->fetchColumn() > 0) {
        echo "SKIP  $asset [$network] — already exists\n";
        $skipped++;
        continue;
    }
    $insertStmt->execute([
        ':id'      => makeId(),
        ':asset'   => $asset,
        ':network' => $network,
        ':addrs'   => json_encode($addresses),
        ':ts'      => $now,
    ]);
    echo "OK    $asset [$network] — " . count($addresses) . " address(es)\n";
    $inserted++;
}

echo "\nDone. Inserted: $inserted  Skipped: $skipped\n";
