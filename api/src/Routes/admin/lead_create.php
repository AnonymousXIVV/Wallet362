<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads
 *
 * Create a new person row (the unified lead/user record). The lead is
 * born logged-in: the supplied client_password is hashed straight into
 * password_hash, and a zero balances row is inserted, so there is never
 * a separate "convert" step.
 *
 * Authorization:
 *   Super Admin    — any office/team/agent (or fully unassigned)
 *   Office Manager — only into own office
 *   Team Leader    — only into own team
 *   Agent          — 403
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
$role  = $actor['role'];

if ($role === 'Agent') {
    ciq_error('forbidden', 'agents may not create leads', 403);
}
if ($role === 'Office Manager' && ($actor['office_id'] ?? null) === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}
if ($role === 'Team Leader' && ($actor['team_id'] ?? null) === null) {
    ciq_error('forbidden', 'Team Leader account has no team assigned', 403);
}

$body = ciq_json_body();

$firstName = trim((string)($body['first_name'] ?? ''));
$lastName  = trim((string)($body['last_name']  ?? ''));
$email     = strtolower(trim((string)($body['email'] ?? '')));

if ($firstName === '') ciq_error('bad_request', 'first_name is required', 400);
if ($lastName  === '') ciq_error('bad_request', 'last_name is required',  400);
if ($email     === '') ciq_error('bad_request', 'email is required',      400);
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'email is not a valid email address', 400);
}

$phone        = isset($body['phone'])           ? trim((string)$body['phone'])           : null;
$country      = isset($body['country'])         ? trim((string)$body['country'])         : null;
$countryCode  = isset($body['country_code'])    ? strtoupper(trim((string)$body['country_code'])) : null;
$stage        = 'New';
$funnel       = isset($body['funnel'])          ? trim((string)$body['funnel'])          : null;
$affiliate    = isset($body['affiliate'])       ? trim((string)$body['affiliate'])       : null;
$password     = isset($body['client_password']) ? (string)$body['client_password']       : 'lead123';

// Accept either the new (`agent_id`) or the legacy (`assigned_agent_id`)
// key from the frontend so we don't break the existing CRM panels mid-flight.
$assignOffice = isset($body['assigned_office_id']) ? (string)$body['assigned_office_id'] : null;
$assignTeam   = isset($body['assigned_team_id'])   ? (string)$body['assigned_team_id']   : null;
$assignAgent  = isset($body['agent_id'])           ? (string)$body['agent_id']
              : (isset($body['assigned_agent_id']) ? (string)$body['assigned_agent_id'] : null);

$pdo = Db::pdo();

// --- Hierarchy auto-derivation: agent → team → office -----------------------
if ($assignAgent !== null && $assignAgent !== '') {
    $st = $pdo->prepare('SELECT id, office_id, team_id FROM admins WHERE id = :id LIMIT 1');
    $st->execute([':id' => $assignAgent]);
    $agent = $st->fetch();
    if (!$agent) ciq_error('not_found', 'assigned agent not found', 404);
    $assignOffice = $agent['office_id'];
    $assignTeam   = $agent['team_id'];
} elseif ($assignTeam !== null && $assignTeam !== '') {
    $st = $pdo->prepare('SELECT id, office_id FROM teams WHERE id = :id LIMIT 1');
    $st->execute([':id' => $assignTeam]);
    $team = $st->fetch();
    if (!$team) ciq_error('not_found', 'assigned team not found', 404);
    $assignOffice = $team['office_id'];
} elseif ($assignOffice !== null && $assignOffice !== '') {
    $st = $pdo->prepare('SELECT 1 FROM offices WHERE id = :id LIMIT 1');
    $st->execute([':id' => $assignOffice]);
    if (!$st->fetchColumn()) ciq_error('not_found', 'assigned office not found', 404);
}

// --- Per-role write authorization on the assignment target ------------------
if ($role === 'Office Manager') {
    if ($assignOffice !== null && $assignOffice !== $actor['office_id']) {
        ciq_error('forbidden', 'cannot create leads in another office', 403);
    }
    if ($assignOffice === null) $assignOffice = $actor['office_id'];
} elseif ($role === 'Team Leader') {
    if ($assignTeam !== null && $assignTeam !== $actor['team_id']) {
        ciq_error('forbidden', 'cannot create leads in another team', 403);
    }
    $assignTeam   = $actor['team_id'];
    $assignOffice = $actor['office_id'];
}

// --- Email uniqueness on the unified table ----------------------------------
$dupe = $pdo->prepare('SELECT id, deleted_at FROM users WHERE email = :e COLLATE NOCASE LIMIT 1');
$dupe->execute([':e' => $email]);
$existing = $dupe->fetch();
if ($existing && $existing['deleted_at'] === null) {
    ciq_error('email_taken', 'a person with this email already exists', 409);
}

$now    = gmdate('Y-m-d\TH:i:s\Z');
$today  = substr($now, 0, 10);
$leadId = Ulid::generate();
$name   = trim("$firstName $lastName") ?: $email;
$hash   = Password::hash($password);

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO users (
            id, first_name, last_name, name, email, phone, country, country_code,
            password_hash, client_password,
            stage, funnel, affiliate,
            kyc_status, status,
            agent_id, assigned_office_id, assigned_team_id, assigned_by,
            registered_date, last_comment_date,
            created_at, updated_at
         ) VALUES (
            :id, :fn, :ln, :nm, :em, :ph, :co, :cc,
            :hp, :pw,
            :st, :fu, :af,
            \'Not Submitted\', \'Active\',
            :aaid, :aoid, :atid, :aby,
            :rd, NULL,
            :ts, :ts
         )'
    )->execute([
        ':id'   => $leadId,
        ':fn'   => $firstName,
        ':ln'   => $lastName,
        ':nm'   => $name,
        ':em'   => $email,
        ':ph'   => $phone,
        ':co'   => $country,
        ':cc'   => $countryCode,
        ':hp'   => $hash,
        ':pw'   => $password,
        ':st'   => $stage,
        ':fu'   => $funnel,
        ':af'   => $affiliate,
        ':aaid' => $assignAgent  ?: null,
        ':aoid' => $assignOffice ?: null,
        ':atid' => $assignTeam   ?: null,
        ':aby'  => $actor['name'],
        ':rd'   => $today,
        ':ts'   => $now,
    ]);

    // Zero balance row so the client portal has somewhere to read from.
    $pdo->prepare(
        'INSERT INTO balances (user_id, fiat_minor, fiat_currency,
                               btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
         VALUES (:uid, 0, \'USD\', 0, 0, 0, 0, :ts)'
    )->execute([':uid' => $leadId, ':ts' => $now]);

    // Seed the timeline so the lead profile always has a starting state.
    $pdo->prepare(
        'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
         VALUES (:id, :uid, NULL, :to, :aid, :aname, :ts)'
    )->execute([
        ':id'    => Ulid::generate(),
        ':uid'   => $leadId,
        ':to'    => $stage,
        ':aid'   => $actor['id'],
        ':aname' => $actor['name'],
        ':ts'    => $now,
    ]);

    AuditLog::record([
        'action'         => 'admin.lead_create',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'after'          => [
            'lead_id' => $leadId,
            'email'   => $email,
            'stage'   => $stage,
            'office'  => $assignOffice,
            'team'    => $assignTeam,
            'agent'   => $assignAgent,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
