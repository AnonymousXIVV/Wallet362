<?php
declare(strict_types=1);

/**
 * CLI: Seed REAL organizational data into the database.
 *
 *   php api/seed_real_data.php
 *
 * This script:
 *   1. Wipes existing offices, teams, leads, lead history/comments, and all
 *      non–Super Admin admin rows (so we start from a clean slate).
 *   2. Creates 3 offices, each paired with an Office Manager.
 *   3. Creates 2 teams per office (6 teams total), each paired with a Team Leader.
 *   4. Creates 3 Agents per team (18 agents total).
 *   5. Creates 100 leads distributed across the agents (with the corresponding
 *      team_id and office_id auto-derived from the agent), every lead gets a
 *      seeded status_history row so the timeline displays correctly.
 *
 * Default password for every staff account: ChainIQ!2026
 *
 * Idempotent: re-running wipes the previous seed and re-inserts a fresh one.
 */

require __DIR__ . '/src/Bootstrap.php';

use CIQ\Db;
use CIQ\Password;
use CIQ\Ulid;

// Bootstrap installs an HTTP-oriented exception handler. In CLI we want the
// real PDO/PHP exception to be visible on stderr instead of an HTTP 500 echo.
restore_exception_handler();
set_exception_handler(function (\Throwable $e): void {
    fwrite(STDERR, "ERROR: " . $e->getMessage() . "\n" . $e->getTraceAsString() . "\n");
    exit(1);
});

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$DEFAULT_PASSWORD = 'ChainIQ!2026';
$passwordHash     = Password::hash($DEFAULT_PASSWORD);

// ---------------------------------------------------------------------------
// 1. Wipe existing CRM/org data
// ---------------------------------------------------------------------------
echo "Wiping existing org + people data...\n";

// Disable FK enforcement during the wipe so we can clear admin rows that are
// referenced by RESTRICT-style foreign keys (cards.issued_by, transactions.created_by,
// audit_log.actor_admin_id). Re-enabled immediately afterwards.
$pdo->exec('PRAGMA foreign_keys = OFF');

$pdo->beginTransaction();
try {
    $pdo->exec('DELETE FROM user_comments');
    $pdo->exec('DELETE FROM user_status_history');

    // Cards / transactions / withdrawals / messages / kyc / balances / users —
    // every person row in the unified table goes; we rebuild from scratch.
    $pdo->exec('DELETE FROM withdrawals');
    $pdo->exec('DELETE FROM transactions');
    $pdo->exec('DELETE FROM cards');
    $pdo->exec('DELETE FROM kyc_documents');
    $pdo->exec('DELETE FROM messages');
    $pdo->exec('DELETE FROM notifications');
    $pdo->exec('DELETE FROM admin_notifications');
    $pdo->exec('DELETE FROM one_shot_tokens');
    $pdo->exec('DELETE FROM balances');
    $pdo->exec('DELETE FROM users');

    // Drop every admin row that is not a Super Admin (keeps the seed_admin
    // accounts you may already use to log in).
    $pdo->exec("DELETE FROM admins WHERE role <> 'Super Admin'");
    $pdo->exec('DELETE FROM teams');
    $pdo->exec('DELETE FROM offices');
    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

$pdo->exec('PRAGMA foreign_keys = ON');

// ---------------------------------------------------------------------------
// 2. Insert offices + office managers
// ---------------------------------------------------------------------------
echo "Creating offices and office managers...\n";

$officesSpec = [
    ['name' => 'London',   'manager' => 'James Whitford',  'email' => 'james.whitford@chainiq.local'],
    ['name' => 'New York', 'manager' => 'Sophia Martinez', 'email' => 'sophia.martinez@chainiq.local'],
    ['name' => 'Singapore','manager' => 'Daniel Chen',     'email' => 'daniel.chen@chainiq.local'],
];

$offices = [];

$pdo->beginTransaction();
try {
    foreach ($officesSpec as $spec) {
        $officeId  = Ulid::generate();
        $managerId = Ulid::generate();

        $pdo->prepare(
            'INSERT INTO offices (id, name, created_at) VALUES (:id, :n, :ts)'
        )->execute([':id' => $officeId, ':n' => $spec['name'], ':ts' => $now]);

        $pdo->prepare(
            "INSERT INTO admins
                (id, name, email, password_hash, plain_password, role, office_id, team_id, status, created_at)
             VALUES (:id, :n, :e, :ph, :pw, 'Office Manager', :oid, NULL, 'Active', :ts)"
        )->execute([
            ':id'  => $managerId,
            ':n'   => $spec['manager'],
            ':e'   => $spec['email'],
            ':ph'  => $passwordHash,
            ':pw'  => $DEFAULT_PASSWORD,
            ':oid' => $officeId,
            ':ts'  => $now,
        ]);

        $offices[] = [
            'id'        => $officeId,
            'name'      => $spec['name'],
            'managerId' => $managerId,
        ];
    }
    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// ---------------------------------------------------------------------------
// 3. Teams + team leaders (2 per office)
// ---------------------------------------------------------------------------
echo "Creating teams and team leaders...\n";

$teamsSpec = [
    'London'    => [
        ['team' => 'Sales Alpha', 'leader' => 'Olivia Bennett', 'email' => 'olivia.bennett@chainiq.local'],
        ['team' => 'Sales Bravo', 'leader' => 'Liam Patel',     'email' => 'liam.patel@chainiq.local'],
    ],
    'New York'  => [
        ['team' => 'Sales Charlie', 'leader' => 'Ava Robinson',  'email' => 'ava.robinson@chainiq.local'],
        ['team' => 'Sales Delta',   'leader' => 'Noah Williams', 'email' => 'noah.williams@chainiq.local'],
    ],
    'Singapore' => [
        ['team' => 'Sales Echo',    'leader' => 'Mei Tan',       'email' => 'mei.tan@chainiq.local'],
        ['team' => 'Sales Foxtrot', 'leader' => 'Rajesh Kumar',  'email' => 'rajesh.kumar@chainiq.local'],
    ],
];

$teams = [];

$pdo->beginTransaction();
try {
    foreach ($offices as $office) {
        foreach ($teamsSpec[$office['name']] as $spec) {
            $teamId   = Ulid::generate();
            $leaderId = Ulid::generate();

            $pdo->prepare(
                'INSERT INTO teams (id, office_id, name, max_size, created_at)
                 VALUES (:id, :oid, :n, :ms, :ts)'
            )->execute([
                ':id'  => $teamId,
                ':oid' => $office['id'],
                ':n'   => $spec['team'],
                ':ms'  => 10,
                ':ts'  => $now,
            ]);

            $pdo->prepare(
                "INSERT INTO admins
                    (id, name, email, password_hash, plain_password, role, office_id, team_id, status, created_at)
                 VALUES (:id, :n, :e, :ph, :pw, 'Team Leader', :oid, :tid, 'Active', :ts)"
            )->execute([
                ':id'  => $leaderId,
                ':n'   => $spec['leader'],
                ':e'   => $spec['email'],
                ':ph'  => $passwordHash,
                ':pw'  => $DEFAULT_PASSWORD,
                ':oid' => $office['id'],
                ':tid' => $teamId,
                ':ts'  => $now,
            ]);

            $teams[] = [
                'id'       => $teamId,
                'name'     => $spec['team'],
                'officeId' => $office['id'],
                'leaderId' => $leaderId,
            ];
        }
    }
    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// ---------------------------------------------------------------------------
// 4. Agents (3 per team → 18 total)
// ---------------------------------------------------------------------------
echo "Creating agents...\n";

$agentNames = [
    'Sales Alpha'   => ['Ethan Brooks',     'Mia Carter',    'Lucas Hayes'],
    'Sales Bravo'   => ['Charlotte Reed',   'Henry Sullivan','Amelia Foster'],
    'Sales Charlie' => ['Benjamin Cooper',  'Harper Bryant', 'Mason Diaz'],
    'Sales Delta'   => ['Evelyn Murphy',    'Logan Rivera',  'Aria Bennett'],
    'Sales Echo'    => ['Wei Zhang',        'Priya Shah',    'Hiro Yamada'],
    'Sales Foxtrot' => ['Aisha Khan',       'Marco Rossi',   'Yuki Sato'],
];

$agents = [];

$pdo->beginTransaction();
try {
    foreach ($teams as $team) {
        foreach ($agentNames[$team['name']] as $fullName) {
            $agentId = Ulid::generate();
            $slug    = strtolower(preg_replace('/[^A-Za-z0-9]+/', '.', $fullName));
            $email   = $slug . '@chainiq.local';

            $pdo->prepare(
                "INSERT INTO admins
                    (id, name, email, password_hash, plain_password, role, office_id, team_id, status, created_at)
                 VALUES (:id, :n, :e, :ph, :pw, 'Agent', :oid, :tid, 'Active', :ts)"
            )->execute([
                ':id'  => $agentId,
                ':n'   => $fullName,
                ':e'   => $email,
                ':ph'  => $passwordHash,
                ':pw'  => $DEFAULT_PASSWORD,
                ':oid' => $team['officeId'],
                ':tid' => $team['id'],
                ':ts'  => $now,
            ]);

            $agents[] = [
                'id'       => $agentId,
                'name'     => $fullName,
                'teamId'   => $team['id'],
                'officeId' => $team['officeId'],
            ];
        }
    }
    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// ---------------------------------------------------------------------------
// 5. Leads (100, distributed evenly across agents, with realistic data)
// ---------------------------------------------------------------------------
echo "Creating 100 leads...\n";

$firstNames = [
    'Alexander','Sophia','William','Isabella','Michael','Emma','Daniel','Olivia',
    'Matthew','Charlotte','David','Amelia','Joseph','Mia','James','Harper',
    'Andrew','Evelyn','Ryan','Abigail','Christopher','Ella','Joshua','Scarlett',
    'Nathan','Grace','Samuel','Chloe','Tyler','Zoe','Sebastian','Lily',
    'Owen','Hannah','Caleb','Layla','Gabriel','Aria','Isaac','Riley',
    'Nicholas','Nora','Jonathan','Penelope','Adrian','Stella','Aaron','Aurora',
    'Eric','Hazel',
];
$lastNames = [
    'Anderson','Brown','Carter','Davis','Evans','Fisher','Garcia','Harris',
    'Iverson','Johnson','King','Lewis','Mitchell','Nelson','Owens','Parker',
    'Quinn','Roberts','Smith','Taylor','Underwood','Vargas','Walker','Xavier',
    'Young','Zimmerman','Bennett','Coleman','Dixon','Ellis','Foster','Graham',
    'Hughes','Ingram','Jenkins','Kelly','Lopez','Morgan','Nash','Obrien',
    'Powell','Reed','Stewart','Turner','Vance','Wells','Yates','Bailey',
    'Cole','Dean',
];
$countries = [
    ['United Kingdom', 'GB', '+44'],
    ['United States',  'US', '+1'],
    ['Germany',        'DE', '+49'],
    ['France',         'FR', '+33'],
    ['Spain',          'ES', '+34'],
    ['Italy',          'IT', '+39'],
    ['Netherlands',    'NL', '+31'],
    ['Singapore',      'SG', '+65'],
    ['Australia',      'AU', '+61'],
    ['Canada',         'CA', '+1'],
    ['Japan',          'JP', '+81'],
    ['Brazil',         'BR', '+55'],
];
$stages = ['New','Contacted','Qualified','Proposal','Negotiation','Converted','Lost'];
// Skewed weighting: a healthy pipeline has more leads at the top of the funnel.
$stageWeights = ['New'=>30,'Contacted'=>25,'Qualified'=>15,'Proposal'=>10,'Negotiation'=>8,'Converted'=>7,'Lost'=>5];
$stagePool = [];
foreach ($stageWeights as $stage => $w) {
    for ($i = 0; $i < $w; $i++) $stagePool[] = $stage;
}
$funnels    = ['Organic','Google Ads','Facebook Ads','Referral','Webinar','Cold Outreach','Affiliate'];
$affiliates = ['Direct','PartnerA','PartnerB','InfluencerX','InfluencerY','MediaNetwork','Newsletter'];

mt_srand(424242); // deterministic distribution; safe to re-run

$emailDedup = [];

$pdo->beginTransaction();
try {
    for ($i = 0; $i < 100; $i++) {
        $first = $firstNames[$i % count($firstNames)];
        $last  = $lastNames[($i * 7) % count($lastNames)];

        // Make email unique even when name combos repeat.
        $base  = strtolower($first . '.' . $last);
        $email = $base . '@example.com';
        $bump  = 1;
        while (isset($emailDedup[$email])) {
            $bump++;
            $email = $base . $bump . '@example.com';
        }
        $emailDedup[$email] = true;

        [$country, $cc, $dial] = $countries[mt_rand(0, count($countries) - 1)];
        $phone = $dial . ' ' . mt_rand(200, 999) . ' ' . str_pad((string)mt_rand(0, 999999), 6, '0', STR_PAD_LEFT);

        $stage     = $stagePool[mt_rand(0, count($stagePool) - 1)];
        $funnel    = $funnels[mt_rand(0, count($funnels) - 1)];
        $affiliate = $affiliates[mt_rand(0, count($affiliates) - 1)];

        // Round-robin assign to an agent so distribution is even across teams/offices.
        $agent = $agents[$i % count($agents)];

        // Spread created_at across the last 90 days for realistic timelines.
        $daysAgo = mt_rand(0, 90);
        $createdAt = gmdate('Y-m-d\TH:i:s\Z', time() - ($daysAgo * 86400));
        $regDate   = substr($createdAt, 0, 10);

        $leadId    = Ulid::generate();
        $leadPwd   = 'lead123';
        $leadHash  = Password::hash($leadPwd);
        $fullName  = trim("$first $last");

        $pdo->prepare(
            'INSERT INTO users (
                id, first_name, last_name, name, email, phone, country, country_code,
                password_hash, client_password,
                stage, funnel, affiliate,
                kyc_status, status,
                agent_id, assigned_office_id, assigned_team_id, assigned_by,
                registered_date, last_comment_date, created_at, updated_at
             ) VALUES (
                :id, :fn, :ln, :nm, :em, :ph, :co, :cc,
                :hp, :pw,
                :st, :fu, :af,
                \'Not Submitted\', \'Active\',
                :aaid, :aoid, :atid, :aby,
                :rd, NULL, :ts, :ts
             )'
        )->execute([
            ':id'   => $leadId,
            ':fn'   => $first,
            ':ln'   => $last,
            ':nm'   => $fullName,
            ':em'   => strtolower($email),
            ':ph'   => $phone,
            ':co'   => $country,
            ':cc'   => $cc,
            ':hp'   => $leadHash,
            ':pw'   => $leadPwd,
            ':st'   => $stage,
            ':fu'   => $funnel,
            ':af'   => $affiliate,
            ':aaid' => $agent['id'],
            ':aoid' => $agent['officeId'],
            ':atid' => $agent['teamId'],
            ':aby'  => 'Seed Script',
            ':rd'   => $regDate,
            ':ts'   => $createdAt,
        ]);

        // Zero balance row so the client portal has somewhere to read from.
        $pdo->prepare(
            'INSERT INTO balances (user_id, fiat_minor, fiat_currency,
                                   btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
             VALUES (:uid, 0, \'USD\', 0, 0, 0, 0, :ts)'
        )->execute([':uid' => $leadId, ':ts' => $createdAt]);

        // Seed the timeline so the lead profile always has a starting state.
        $pdo->prepare(
            'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
             VALUES (:id, :uid, NULL, :to, NULL, :bn, :ts)'
        )->execute([
            ':id'  => Ulid::generate(),
            ':uid' => $leadId,
            ':to'  => $stage,
            ':bn'  => 'Seed Script',
            ':ts'  => $createdAt,
        ]);
    }
    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------
$officeCount = (int)$pdo->query('SELECT COUNT(*) FROM offices')->fetchColumn();
$teamCount   = (int)$pdo->query('SELECT COUNT(*) FROM teams')->fetchColumn();
$omCount     = (int)$pdo->query("SELECT COUNT(*) FROM admins WHERE role='Office Manager'")->fetchColumn();
$tlCount     = (int)$pdo->query("SELECT COUNT(*) FROM admins WHERE role='Team Leader'")->fetchColumn();
$agCount     = (int)$pdo->query("SELECT COUNT(*) FROM admins WHERE role='Agent'")->fetchColumn();
$leadCount   = (int)$pdo->query('SELECT COUNT(*) FROM users WHERE deleted_at IS NULL')->fetchColumn();

echo "\n--- Seed complete ---\n";
echo "Offices:         $officeCount\n";
echo "Teams:           $teamCount\n";
echo "Office Managers: $omCount\n";
echo "Team Leaders:    $tlCount\n";
echo "Agents:          $agCount\n";
echo "Leads (live):    $leadCount\n";
echo "\nDefault password for every staff account: $DEFAULT_PASSWORD\n";
