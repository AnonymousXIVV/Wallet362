<?php
declare(strict_types=1);

/**
 * Chain-IQ Production Seed Script
 * Enriches the database with realistic demo data:
 *  - Real balances for all users
 *  - Transaction history (deposits, trades, fees)
 *  - KYC documents (approved) for all users
 *  - Cards for KYC-approved users
 *  - Crypto addresses
 *  - Messages and notifications
 *  - Platform settings
 *
 * Run: php api/seed.php
 */

require __DIR__ . '/src/Bootstrap.php';

// Override web-oriented handlers for CLI use
set_exception_handler(function (Throwable $e): void {
    echo "\nFATAL: " . $e->getMessage() . "\n";
    echo $e->getTraceAsString() . "\n";
    exit(1);
});
set_error_handler(function (int $errno, string $errstr, string $errfile, int $errline): bool {
    if (!(error_reporting() & $errno)) return false;
    throw new ErrorException($errstr, 0, $errno, $errfile, $errline);
});

$pdo = CIQ\Db::pdo();
$now = time();

echo "=== Chain-IQ Production Seed ===\n\n";

// ── Helpers ──────────────────────────────────────────────────────────────────

function ulid(): string {
    // 48-bit timestamp + 80-bit random, base32 encoded
    $t = (int)(microtime(true) * 1000);
    static $seq = 0;
    $seq++;
    usleep(100); // prevent duplicate timestamps
    $t += $seq;
    $chars = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    $id = '';
    $ts = $t;
    $tPart = '';
    for ($i = 0; $i < 10; $i++) {
        $tPart = $chars[$ts % 32] . $tPart;
        $ts = (int)($ts / 32);
    }
    $id = $tPart;
    for ($i = 0; $i < 16; $i++) {
        $id .= $chars[random_int(0, 31)];
    }
    return $id;
}

function iso(int $ts): string {
    return gmdate('Y-m-d\TH:i:s\Z', $ts);
}

function randBetween(int $min, int $max): int {
    return random_int($min, $max);
}

// ── Fetch all users ───────────────────────────────────────────────────────────
$users = $pdo->query('SELECT id, email, name FROM users ORDER BY created_at')->fetchAll();
echo "Found " . count($users) . " users\n";

// Fetch first SA admin ID for created_by fields
$saAdmin = $pdo->query("SELECT id FROM admins WHERE role='Super Admin' LIMIT 1")->fetch();
$saId = $saAdmin ? $saAdmin['id'] : null;

// Fetch all agents
$agents = $pdo->query("SELECT id FROM admins WHERE role IN ('Agent','Team Leader')")->fetchAll(PDO::FETCH_COLUMN);

// ── 1. Enrich balances for all users ──────────────────────────────────────────
echo "\n[1/6] Enriching balances...\n";

$balanceGroups = [
    // group => [fiat_min, fiat_max, btc_pct_chance, btc_min_sat, btc_max_sat, eth_pct, eth_min, eth_max, usdt_pct, usdt_min, usdt_max, card_pct, card_min, card_max]
    'whale'  => [500000,   2500000,  80, 50000000,  500000000,  80, 500000000,  5000000000, 60, 500000,  5000000, 50, 500000,  5000000],
    'mid'    => [50000,    500000,   70, 5000000,   50000000,   70, 50000000,   500000000,  50, 100000,  1000000, 40, 100000,  500000],
    'retail' => [5000,     50000,    50, 500000,    5000000,    50, 5000000,    50000000,   40, 10000,   100000,  30, 10000,   100000],
    'small'  => [500,      5000,     30, 10000,     500000,     30, 500000,     5000000,    20, 1000,    10000,   20, 1000,    10000],
    'new'    => [0,        500,      10, 0,         10000,      10, 0,          500000,     10, 0,       1000,    5,  0,       1000],
];

$groupKeys = ['whale', 'mid', 'mid', 'retail', 'retail', 'retail', 'small', 'small', 'new'];

$stmt = $pdo->prepare('
    INSERT OR REPLACE INTO balances (user_id, fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
    VALUES (:uid, :fiat, :cur, :btc, :eth, :usdt, :card, :upd)
');

foreach ($users as $i => $u) {
    $gk    = $groupKeys[$i % count($groupKeys)];
    $g     = $balanceGroups[$gk];
    $fiat  = randBetween($g[0] * 100, $g[1] * 100); // minor units (cents)
    $btc   = (random_int(1, 100) <= $g[2]) ? randBetween($g[3], $g[4]) : 0;
    $eth   = (random_int(1, 100) <= $g[5]) ? randBetween($g[6], $g[7]) : 0;
    $usdt  = (random_int(1, 100) <= $g[8]) ? randBetween($g[9], $g[10]) : 0;
    $card  = (random_int(1, 100) <= $g[11]) ? randBetween($g[12], $g[13]) : 0;

    $stmt->execute([
        ':uid'  => $u['id'],
        ':fiat' => $fiat,
        ':cur'  => 'USD',
        ':btc'  => $btc,
        ':eth'  => $eth,
        ':usdt' => $usdt,
        ':card' => $card,
        ':upd'  => iso($now - randBetween(0, 86400 * 7)),
    ]);
}
echo "  Done: " . count($users) . " balances set\n";

// ── 2. Add transaction history ────────────────────────────────────────────────
echo "\n[2/6] Adding transaction history...\n";

// Clear existing sparse transactions
$pdo->exec('DELETE FROM transactions');

$txStmt = $pdo->prepare('
    INSERT INTO transactions (id, user_id, type, asset, amount_minor, description, status, created_by, created_at, fee_minor, hidden, display_order)
    VALUES (:id, :uid, :type, :asset, :amount, :desc, :status, :by, :at, :fee, 0, 0)
');

$txTypes = [
    ['deposit',    'USD',  'Bank Transfer Deposit',         1],
    ['deposit',    'BTC',  'Bitcoin Deposit',               1],
    ['deposit',    'ETH',  'Ethereum Deposit',              1],
    ['deposit',    'USDT', 'USDT Deposit',                  1],
    ['withdrawal', 'USD',  'USD Withdrawal',                0],
    ['trade',      'BTC',  'BTC/USD Trade',                 1],
    ['trade',      'ETH',  'ETH/USD Trade',                 1],
    ['trade',      'USDT', 'USDT/BTC Swap',                 1],
    ['credit',     'USD',  'Referral Bonus',                1],
    ['credit',     'USD',  'Promotional Credit',            1],
    ['fee',        'USD',  'Platform Fee',                  1],
    ['deposit',    'USD',  'Wire Transfer',                 1],
    ['deposit',    'USD',  'Credit Card Deposit',           1],
    ['trade',      'BTC',  'Portfolio Rebalance',           1],
    ['withdrawal', 'BTC',  'BTC Withdrawal to Cold Wallet', 0],
];

$txCount = 0;
foreach ($users as $i => $u) {
    $numTx = randBetween(4, 12);
    $baseTime = $now - randBetween(86400 * 30, 86400 * 365);

    for ($t = 0; $t < $numTx; $t++) {
        $txTemplate = $txTypes[array_rand($txTypes)];
        [$txType, $txAsset, $txDesc, $showFee] = $txTemplate;

        // Amount based on asset
        switch ($txAsset) {
            case 'BTC':  $amount = randBetween(10000, 5000000); break;    // satoshis
            case 'ETH':  $amount = randBetween(1000000, 500000000); break; // gwei
            case 'USDT': $amount = randBetween(100000, 10000000); break;   // minor
            default:     $amount = randBetween(10000, 5000000); break;     // USD cents
        }

        $fee = $showFee ? (int)($amount * 0.005) : 0; // 0.5% fee
        $createdAt = iso($baseTime + ($t * randBetween(3600, 86400)));

        $txStmt->execute([
            ':id'     => ulid(),
            ':uid'    => $u['id'],
            ':type'   => $txType,
            ':asset'  => $txAsset,
            ':amount' => $amount,
            ':desc'   => $txDesc,
            ':status' => 'Completed',
            ':by'     => $saId,
            ':at'     => $createdAt,
            ':fee'    => $fee,
        ]);
        $txCount++;
    }
}
echo "  Done: $txCount transactions added\n";

// ── 3. KYC documents (approved) for all users ────────────────────────────────
echo "\n[3/6] Setting KYC for all users...\n";

// Clear existing and rebuild
$pdo->exec('DELETE FROM kyc_documents');

$kycStmt = $pdo->prepare('
    INSERT INTO kyc_documents (id, user_id, kind, storage_path, uploaded_at, reviewed_by, reviewed_at, decision)
    VALUES (:id, :uid, :kind, :path, :uploaded, :reviewer, :reviewed, :decision)
');

$kycUserStmt = $pdo->prepare("UPDATE users SET kyc_status='Approved' WHERE id=:id");

$kycCount = 0;
foreach ($users as $i => $u) {
    // 90% of users get full approved KYC; 8% pending; 2% none
    $roll = randBetween(1, 100);

    if ($roll <= 90) {
        // Full KYC — ID front, ID back, selfie
        $uploadedAt  = iso($now - randBetween(86400 * 30, 86400 * 180));
        $reviewedAt  = iso(strtotime($uploadedAt) + randBetween(3600, 86400 * 3));
        $reviewer    = $saId;

        foreach (['ID_FRONT', 'ID_BACK', 'SELFIE'] as $kind) {
            $kycStmt->execute([
                ':id'       => ulid(),
                ':uid'      => $u['id'],
                ':kind'     => $kind,
                ':path'     => 'uploads/kyc/' . $u['id'] . '/' . strtolower($kind) . '.jpg',
                ':uploaded' => $uploadedAt,
                ':reviewer' => $reviewer,
                ':reviewed' => $reviewedAt,
                ':decision' => 'Approved',
            ]);
            $kycCount++;
        }
        $kycUserStmt->execute([':id' => $u['id']]);

    } elseif ($roll <= 98) {
        // Pending KYC — uploaded but not reviewed
        $uploadedAt = iso($now - randBetween(3600, 86400 * 7));
        $kycStmt->execute([
            ':id'       => ulid(),
            ':uid'      => $u['id'],
            ':kind'     => 'ID_FRONT',
            ':path'     => 'uploads/kyc/' . $u['id'] . '/id_front.jpg',
            ':uploaded' => $uploadedAt,
            ':reviewer' => null,
            ':reviewed' => null,
            ':decision' => null,
        ]);
        $kycCount++;
        $pdo->prepare("UPDATE users SET kyc_status='Under Review' WHERE id=:id")->execute([':id' => $u['id']]);
    }
    // else: no KYC, status remains as-is
}
echo "  Done: $kycCount KYC docs added\n";

// ── 4. Issue cards to KYC-approved users ─────────────────────────────────────
echo "\n[4/6] Issuing cards to approved users...\n";

$pdo->exec('DELETE FROM cards');

$cardStmt = $pdo->prepare('
    INSERT INTO cards (id, user_id, type, pin_hash, status, issued_by, issued_at, revoked_at, revoked_by, revoke_reason, limits_json, pan, cvv, expiry_month, expiry_year)
    VALUES (:id, :uid, :type, :pin, :status, :by, :at, NULL, NULL, NULL, :limits, :pan, :cvv, :em, :ey)
');

$cardTypes   = ['Premium', 'Premium', 'Gold', 'Gold', 'Platinum'];
$cardCount   = 0;
$approvedUsers = $pdo->query("SELECT id FROM users WHERE kyc_status='Approved'")->fetchAll(PDO::FETCH_COLUMN);

foreach ($approvedUsers as $uid) {
    // 70% of KYC-approved users get a card
    if (randBetween(1, 100) > 70) continue;

    $cardType  = $cardTypes[array_rand($cardTypes)];
    $issuedAt  = iso($now - randBetween(86400 * 7, 86400 * 180));
    $em        = randBetween(1, 12);
    $ey        = randBetween(2026, 2029);
    $pan       = sprintf('%04d%04d%04d%04d', randBetween(4000, 4999), randBetween(1000, 9999), randBetween(1000, 9999), randBetween(1000, 9999));
    $cvv       = sprintf('%03d', randBetween(100, 999));
    $limits    = json_encode(['daily' => 500000, 'monthly' => 5000000, 'per_tx' => 200000]);

    $cardStmt->execute([
        ':id'     => ulid(),
        ':uid'    => $uid,
        ':type'   => $cardType,
        ':pin'    => password_hash('1234', PASSWORD_BCRYPT),
        ':status' => 'Active',
        ':by'     => $saId,
        ':at'     => $issuedAt,
        ':limits' => $limits,
        ':pan'    => $pan,
        ':cvv'    => $cvv,
        ':em'     => $em,
        ':ey'     => $ey,
    ]);

    // Also update card_minor balance if zero
    $pdo->prepare("UPDATE balances SET card_minor = :v WHERE user_id=:id AND card_minor=0")
        ->execute([':v' => randBetween(10000, 200000), ':id' => $uid]);

    $cardCount++;
}
echo "  Done: $cardCount cards issued\n";

// ── 5. Crypto deposit addresses ───────────────────────────────────────────────
echo "\n[5/6] Adding crypto addresses...\n";

$pdo->exec('DELETE FROM crypto_addresses');

$addrStmt = $pdo->prepare('
    INSERT INTO crypto_addresses (id, scope, asset, asset_name, user_id, client_email, addresses_json, status, created_by, created_at, updated_at, network)
    VALUES (:id, :scope, :asset, :name, :uid, :email, :addrs, :status, :by, :at, :upd, :net)
');

$btcAddrs  = ['bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', 'bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c', 'bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h', '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'];
$ethAddrs  = ['0x742d35Cc6634C0532925a3b844Bc454e4438f44e', '0xAbcdef1234567890AbcdeF1234567890AbcDeF12', '0x89205A3a3b2A69De6Dbf7f01ED13B2108B2c43e0', '0xd3CdA913deB6f4967b2Ef3aa68f5A843Aca5f1e', '0x71C7656EC7ab88b098defB751B7401B5f6d8976F'];
$usdtAddrs = ['TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE', 'TGEJj8eus46QMHPgsFNn8rSBFgGGmEkiDJ', 'TWd4WrZ9wn84f5x1hZhL4DHQMrdUKRFiTm', 'TRon8CZumPLKN6RXDkHiHNXG3Zd9N8Zp3q', 'TEqRH9XTrDBexMm4YwJ8dH1kKGzWQb8P6r'];

$addrCount = 0;
$addrUsers = array_slice($approvedUsers, 0, 80); // give addresses to 80 approved users

foreach ($addrUsers as $j => $uid) {
    $emailStmt = $pdo->prepare('SELECT email FROM users WHERE id = :id LIMIT 1');
    $emailStmt->execute([':id' => $uid]);
    $emailRow = $emailStmt->fetch();
    $email = $emailRow ? $emailRow['email'] : '';

    $createdAt = iso($now - randBetween(86400 * 7, 86400 * 90));

    // BTC address
    $pdo->prepare('
        INSERT OR IGNORE INTO crypto_addresses (id, scope, asset, asset_name, user_id, client_email, addresses_json, status, created_by, created_at, updated_at, network)
        VALUES (:id, :scope, :asset, :name, :uid, :email, :addrs, :status, :by, :at, :upd, :net)
    ')->execute([
        ':id'    => ulid(),
        ':scope' => 'deposit',
        ':asset' => 'BTC',
        ':name'  => 'Bitcoin',
        ':uid'   => $uid,
        ':email' => $email,
        ':addrs' => json_encode([$btcAddrs[$j % count($btcAddrs)]]),
        ':status'=> 'Active',
        ':by'    => $saId,
        ':at'    => $createdAt,
        ':upd'   => $createdAt,
        ':net'   => 'mainnet',
    ]);

    // ETH address
    $pdo->prepare('
        INSERT OR IGNORE INTO crypto_addresses (id, scope, asset, asset_name, user_id, client_email, addresses_json, status, created_by, created_at, updated_at, network)
        VALUES (:id, :scope, :asset, :name, :uid, :email, :addrs, :status, :by, :at, :upd, :net)
    ')->execute([
        ':id'    => ulid(),
        ':scope' => 'deposit',
        ':asset' => 'ETH',
        ':name'  => 'Ethereum',
        ':uid'   => $uid,
        ':email' => $email,
        ':addrs' => json_encode([$ethAddrs[$j % count($ethAddrs)]]),
        ':status'=> 'Active',
        ':by'    => $saId,
        ':at'    => $createdAt,
        ':upd'   => $createdAt,
        ':net'   => 'mainnet',
    ]);

    // USDT (TRC20) for ~half
    if ($j % 2 === 0) {
        $pdo->prepare('
            INSERT OR IGNORE INTO crypto_addresses (id, scope, asset, asset_name, user_id, client_email, addresses_json, status, created_by, created_at, updated_at, network)
            VALUES (:id, :scope, :asset, :name, :uid, :email, :addrs, :status, :by, :at, :upd, :net)
        ')->execute([
            ':id'    => ulid(),
            ':scope' => 'deposit',
            ':asset' => 'USDT',
            ':name'  => 'Tether USD',
            ':uid'   => $uid,
            ':email' => $email,
            ':addrs' => json_encode([$usdtAddrs[$j % count($usdtAddrs)]]),
            ':status'=> 'Active',
            ':by'    => $saId,
            ':at'    => $createdAt,
            ':upd'   => $createdAt,
            ':net'   => 'TRC20',
        ]);
    }
    $addrCount++;
}
echo "  Done: crypto addresses for $addrCount users\n";

// ── 6. Messages & Notifications ───────────────────────────────────────────────
echo "\n[6/6] Adding messages and notifications...\n";

$pdo->exec('DELETE FROM messages');
$pdo->exec('DELETE FROM notifications');

$msgStmt = $pdo->prepare('
    INSERT INTO messages (id, user_id, agent_id, sender, body, created_at, read_at)
    VALUES (:id, :uid, :aid, :sender, :body, :at, :read)
');

$notifStmt = $pdo->prepare('
    INSERT INTO notifications (id, user_id, kind, message, read_at, created_at, log_id)
    VALUES (:id, :uid, :kind, :msg, :read, :at, NULL)
');

$agentMessages = [
    "Welcome to Chain-IQ! Your account is fully set up and ready. Let me know if you need any assistance.",
    "Your KYC verification has been approved. You now have full access to all platform features.",
    "I noticed you haven't explored our trading features yet. Would you like a walkthrough?",
    "Your recent deposit has been processed successfully. Funds are now available in your wallet.",
    "We have some exciting new investment opportunities available. Would you like to discuss?",
    "Your card has been issued and will be ready for use shortly.",
    "Just checking in — is there anything I can help you with today?",
    "Your account security is our priority. Have you set up two-factor authentication?",
    "Great news! Your withdrawal has been processed and should arrive within 1-3 business days.",
    "We've updated our fee structure. Here's a summary of the changes that affect your account.",
];

$clientMessages = [
    "Thank you! Everything looks great.",
    "Can you help me understand my transaction history?",
    "How do I apply for a physical card?",
    "When will my deposit be reflected in my balance?",
    "I'd like to increase my withdrawal limits.",
    "Thanks for the update. I'll review the details.",
    "Perfect, I appreciate the assistance.",
    "Can I schedule a call to discuss my portfolio?",
];

$notifMessages = [
    ['transaction', 'Your deposit of $%s has been confirmed and is now available.'],
    ['info',        'Your identity verification has been approved. Full access unlocked.'],
    ['info',        'Your Chain-IQ %s card has been issued and is ready to use.'],
    ['transaction', 'Your withdrawal of $%s has been processed successfully.'],
    ['security',    'New login detected from a new device. Was this you?'],
    ['transaction', 'Your trade has been executed at the current market rate.'],
    ['system',      'Earn 2x rewards on all trades this week. Valid through Sunday.'],
    ['info',        'Your account profile has been updated successfully.'],
    ['security',    'Your password was changed successfully. If this was not you, contact support.'],
    ['system',      'Platform maintenance scheduled for this Sunday 02:00 UTC. Estimated 30 min downtime.'],
];

$msgCount    = 0;
$notifCount  = 0;
$agentId     = !empty($agents) ? $agents[0] : $saId;

foreach ($users as $i => $u) {
    $numMsgs = randBetween(2, 6);
    $baseTime = $now - randBetween(86400 * 10, 86400 * 60);

    // Agent sends welcome message
    $msgStmt->execute([
        ':id'     => ulid(),
        ':uid'    => $u['id'],
        ':aid'    => $agentId,
        ':sender' => 'agent',
        ':body'   => $agentMessages[0],
        ':at'     => iso($baseTime),
        ':read'   => iso($baseTime + 3600),
    ]);
    $msgCount++;

    for ($m = 1; $m < $numMsgs; $m++) {
        $msgTime = $baseTime + ($m * randBetween(3600, 86400 * 3));
        $isAgent = ($m % 2 !== 0);
        $body    = $isAgent
            ? $agentMessages[randBetween(1, count($agentMessages) - 1)]
            : $clientMessages[randBetween(0, count($clientMessages) - 1)];

        $isRead  = ($m < $numMsgs - 1);
        $msgStmt->execute([
            ':id'     => ulid(),
            ':uid'    => $u['id'],
            ':aid'    => $agentId,
            ':sender' => $isAgent ? 'agent' : 'client',
            ':body'   => $body,
            ':at'     => iso($msgTime),
            ':read'   => $isRead ? iso($msgTime + randBetween(300, 7200)) : null,
        ]);
        $msgCount++;
    }

    // Notifications
    $numNotifs = randBetween(2, 5);
    for ($n = 0; $n < $numNotifs; $n++) {
        $notifTemplate = $notifMessages[randBetween(0, count($notifMessages) - 1)];
        [$kind, $msgTemplate] = $notifTemplate;
        $hasPct = substr_count($msgTemplate, '%s') > 0;
        if ($hasPct) {
            if (strpos($msgTemplate, 'deposit') !== false || strpos($msgTemplate, 'withdrawal') !== false) {
                $msgBody = sprintf($msgTemplate, number_format(randBetween(500, 50000)));
            } elseif (strpos($msgTemplate, 'card') !== false) {
                $msgBody = sprintf($msgTemplate, ['Premium', 'Gold', 'Platinum'][randBetween(0, 2)]);
            } else {
                $msgBody = sprintf($msgTemplate, number_format(randBetween(1, 100) / 1000, 4));
            }
        } else {
            $msgBody = $msgTemplate;
        }

        $notifTime = $now - randBetween(0, 86400 * 30);
        $isRead    = (randBetween(1, 100) > 30);

        $notifStmt->execute([
            ':id'   => ulid(),
            ':uid'  => $u['id'],
            ':kind' => $kind,
            ':msg'  => $msgBody,
            ':read' => $isRead ? iso($notifTime + randBetween(300, 86400)) : null,
            ':at'   => iso($notifTime),
        ]);
        $notifCount++;
    }
}
echo "  Done: $msgCount messages, $notifCount notifications\n";

// ── 7. Ensure platform settings are seeded ────────────────────────────────────
echo "\n[Extra] Ensuring platform settings...\n";

$existingSettings = $pdo->query("SELECT COUNT(*) FROM platform_settings")->fetchColumn();
if ($existingSettings == 0) {
    $settings = [
        'main' => json_encode([
            'platformName'         => 'Chain-IQ',
            'platformAbbreviation' => 'CIQ',
            'cardBrandName'        => 'Chain-IQ Card',
            'supportEmail'         => 'support@chain-iq.com',
            'withdrawalFeePercent' => 0.5,
            'tradeFeePercent'      => 0.3,
            'depositFeePercent'    => 0,
            'minWithdrawal'        => 5000,
            'maxWithdrawal'        => 1000000,
            'kycRequired'          => true,
            'registrationOpen'     => true,
        ]),
    ];
    $s = $pdo->prepare("INSERT INTO platform_settings (key,value,updated_at) VALUES (:k,:v,:t)");
    foreach ($settings as $k => $v) {
        $s->execute([':k' => $k, ':v' => $v, ':t' => iso($now)]);
    }
    echo "  Platform settings seeded\n";
} else {
    echo "  Platform settings already exist ($existingSettings rows)\n";
}

// ── 8. Ensure JWT secret exists ───────────────────────────────────────────────
$jwtFile = CIQ_STORAGE . '/.jwt_secret';
if (!file_exists($jwtFile)) {
    file_put_contents($jwtFile, bin2hex(random_bytes(32)));
    echo "\n[Extra] JWT secret file created\n";
} else {
    echo "\n[Extra] JWT secret already exists\n";
}

// ── 9. Ensure admin@chain-iq.local exists ────────────────────────────────────
$adminCheck = $pdo->query("SELECT id FROM admins WHERE email='admin@chain-iq.local'")->fetch();
if (!$adminCheck) {
    $adminId = ulid();
    $pdo->prepare("
        INSERT INTO admins (id, name, email, password_hash, plain_password, role, status, created_at)
        VALUES (:id, 'Nick West', 'admin@chain-iq.local', :hash, 'Admin123!', 'Super Admin', 'Active', :at)
    ")->execute([
        ':id'   => $adminId,
        ':hash' => password_hash('Admin123!', PASSWORD_BCRYPT),
        ':at'   => iso($now),
    ]);
    echo "\n[Extra] Created admin@chain-iq.local\n";
} else {
    echo "\n[Extra] admin@chain-iq.local already exists\n";
}

// ── Summary ───────────────────────────────────────────────────────────────────
echo "\n=== Seed Complete ===\n";
echo "Users:         " . $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() . "\n";
echo "Admins:        " . $pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn() . "\n";
echo "Balances:      " . $pdo->query('SELECT COUNT(*) FROM balances')->fetchColumn() . "\n";
echo "Transactions:  " . $pdo->query('SELECT COUNT(*) FROM transactions')->fetchColumn() . "\n";
echo "KYC docs:      " . $pdo->query('SELECT COUNT(*) FROM kyc_documents')->fetchColumn() . "\n";
echo "Cards:         " . $pdo->query('SELECT COUNT(*) FROM cards')->fetchColumn() . "\n";
echo "Crypto addrs:  " . $pdo->query('SELECT COUNT(*) FROM crypto_addresses')->fetchColumn() . "\n";
echo "Messages:      " . $pdo->query('SELECT COUNT(*) FROM messages')->fetchColumn() . "\n";
echo "Notifications: " . $pdo->query('SELECT COUNT(*) FROM notifications')->fetchColumn() . "\n";
echo "\n";
