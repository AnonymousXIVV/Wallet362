<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/import
 *
 * Bulk-create up to 1000 leads in one transaction. Super Admin only —
 * matches `POST /api/admin/leads/import` in ARCHITECTURE.md §5.
 *
 * Body:
 *   leads: [
 *     {
 *       first_name (required), last_name (required), email (required),
 *       phone, country, country_code, stage, funnel, affiliate,
 *       client_password,
 *       assigned_office_id, assigned_team_id, assigned_agent_id
 *     }, ...
 *   ]
 *
 * 200 → { created: N, skipped: M, errors: [{row, message}, ...], lead_ids: [...] }
 *
 * Per-row failures (validation error, missing target office/team/agent)
 * are collected into `errors` and counted in `skipped` — the transaction
 * still commits everything that *did* validate. This matches the CRM's
 * "import results" panel which lists row-level failures.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may bulk-import leads', 403);
}

$body  = ciq_json_body();
$leads = $body['leads'] ?? null;
if (!is_array($leads)) ciq_error('bad_request', 'leads must be an array', 400);
if (count($leads) === 0) ciq_error('bad_request', 'leads array is empty', 400);
if (count($leads) > 1000) ciq_error('bad_request', 'cannot import more than 1000 leads at once', 400);

$pdo = Db::pdo();

// Pre-load valid office / team / agent IDs once so per-row validation is in-memory.
$officeIds = array_column($pdo->query('SELECT id FROM offices')->fetchAll(), 'id');
$teamRows  = $pdo->query('SELECT id, office_id FROM teams')->fetchAll();
$agentRows = $pdo->query("SELECT id, office_id, team_id FROM admins WHERE role = 'Agent'")->fetchAll();
$teamMap   = []; foreach ($teamRows  as $t) $teamMap[$t['id']]  = $t;
$agentMap  = []; foreach ($agentRows as $a) $agentMap[$a['id']] = $a;

$errors    = [];
$leadIds   = [];
$now       = gmdate('Y-m-d\TH:i:s\Z');
$today     = substr($now, 0, 10);

$insertLead = $pdo->prepare(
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
);
$insertBalance = $pdo->prepare(
    'INSERT INTO balances (user_id, fiat_minor, fiat_currency,
                           btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
     VALUES (:uid, 0, \'USD\', 0, 0, 0, 0, :ts)'
);
$insertStatus = $pdo->prepare(
    'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
     VALUES (:id, :uid, NULL, :to, :aid, :aname, :ts)'
);

$pdo->beginTransaction();
try {
    foreach ($leads as $i => $raw) {
        $rowNum = $i + 1;
        if (!is_array($raw)) {
            $errors[] = ['row' => $rowNum, 'message' => 'row must be an object'];
            continue;
        }

        $first = trim((string)($raw['first_name'] ?? ''));
        $last  = trim((string)($raw['last_name']  ?? ''));
        $email = trim((string)($raw['email']      ?? ''));
        if ($first === '' || $last === '' || $email === '') {
            $errors[] = ['row' => $rowNum, 'message' => 'first_name, last_name, email are required'];
            continue;
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = ['row' => $rowNum, 'message' => "email '$email' is not valid"];
            continue;
        }

        $assignAgent  = isset($raw['assigned_agent_id'])  ? (string)$raw['assigned_agent_id']  : '';
        $assignTeam   = isset($raw['assigned_team_id'])   ? (string)$raw['assigned_team_id']   : '';
        $assignOffice = isset($raw['assigned_office_id']) ? (string)$raw['assigned_office_id'] : '';

        if ($assignAgent !== '') {
            if (!isset($agentMap[$assignAgent])) {
                $errors[] = ['row' => $rowNum, 'message' => "agent '$assignAgent' not found"];
                continue;
            }
            $assignTeam   = (string)$agentMap[$assignAgent]['team_id'];
            $assignOffice = (string)$agentMap[$assignAgent]['office_id'];
        } elseif ($assignTeam !== '') {
            if (!isset($teamMap[$assignTeam])) {
                $errors[] = ['row' => $rowNum, 'message' => "team '$assignTeam' not found"];
                continue;
            }
            $assignOffice = (string)$teamMap[$assignTeam]['office_id'];
        } elseif ($assignOffice !== '') {
            if (!in_array($assignOffice, $officeIds, true)) {
                $errors[] = ['row' => $rowNum, 'message' => "office '$assignOffice' not found"];
                continue;
            }
        }

        $stage  = 'New';
        $pwd    = (string)($raw['client_password'] ?? 'lead123');
        $leadId = Ulid::generate();
        $name   = trim("$first $last") ?: $email;

        $insertLead->execute([
            ':id'   => $leadId,
            ':fn'   => $first,
            ':ln'   => $last,
            ':nm'   => $name,
            ':em'   => strtolower($email),
            ':ph'   => $raw['phone']        ?? null,
            ':co'   => $raw['country']      ?? null,
            ':cc'   => isset($raw['country_code']) ? strtoupper((string)$raw['country_code']) : null,
            ':hp'   => Password::hash($pwd),
            ':pw'   => $pwd,
            ':st'   => $stage,
            ':fu'   => $raw['funnel']       ?? null,
            ':af'   => $raw['affiliate']    ?? null,
            ':aoid' => $assignOffice ?: null,
            ':atid' => $assignTeam   ?: null,
            ':aaid' => $assignAgent  ?: null,
            ':aby'  => $actor['name'],
            ':rd'   => $today,
            ':ts'   => $now,
        ]);
        $insertBalance->execute([':uid' => $leadId, ':ts' => $now]);
        $insertStatus->execute([
            ':id'    => Ulid::generate(),
            ':uid'   => $leadId,
            ':to'    => $stage,
            ':aid'   => $actor['id'],
            ':aname' => $actor['name'],
            ':ts'    => $now,
        ]);

        $leadIds[] = $leadId;
    }

    AuditLog::record([
        'action'         => 'admin.leads_import',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'after'          => [
            'submitted' => count($leads),
            'created'   => count($leadIds),
            'skipped'   => count($errors),
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'created'  => count($leadIds),
    'skipped'  => count($errors),
    'errors'   => $errors,
    'lead_ids' => $leadIds,
]);
