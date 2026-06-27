<?php
declare(strict_types=1);

/**
 * POST /api/admin/signup-requests/{id}/approve
 * Body: { verification_code, assigned_office_id?, assigned_team_id?, agent_id? }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

if (!function_exists('mb_strlen')) {
    function mb_strlen(string $string, ?string $encoding = null): int
    {
        return strlen($string);
    }
}

$requestId = trim((string)($_GET['signup_request_id'] ?? ''));
if ($requestId === '') {
    ciq_error('bad_request', 'signup request id is required', 400);
}

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admins may approve signups', 403);
}

$body = ciq_json_body();
$code = trim((string)($body['verification_code'] ?? ''));
if (!preg_match('/^\d{6}$/', $code)) {
    ciq_error('bad_request', 'verification_code must be exactly 6 digits', 400);
}

$assignOffice = isset($body['assigned_office_id']) ? trim((string)$body['assigned_office_id']) : null;
$assignTeam   = isset($body['assigned_team_id'])   ? trim((string)$body['assigned_team_id'])   : null;
$assignAgent  = isset($body['agent_id'])           ? trim((string)$body['agent_id'])
              : (isset($body['assigned_agent_id']) ? trim((string)$body['assigned_agent_id']) : null);
if ($assignOffice === '') {
    $assignOffice = null;
}
if ($assignTeam === '') {
    $assignTeam = null;
}
if ($assignAgent === '') {
    $assignAgent = null;
}

$pdo = Db::pdo();
$st = $pdo->prepare('SELECT * FROM signup_requests WHERE id = :id LIMIT 1');
$st->execute([':id' => $requestId]);
$req = $st->fetch();
if (!$req) {
    ciq_error('not_found', 'signup request not found', 404);
}
if ($req['status'] !== 'pending') {
    ciq_error('conflict', 'signup request is not pending', 409);
}

$dupe = $pdo->prepare(
    'SELECT 1 FROM users WHERE email = :e COLLATE NOCASE AND deleted_at IS NULL LIMIT 1'
);
$dupe->execute([':e' => $req['email']]);
if ($dupe->fetchColumn() !== false) {
    ciq_error('email_taken', 'a user with this email already exists', 409);
}

if ($assignAgent !== null) {
    $a = $pdo->prepare('SELECT id, office_id, team_id FROM admins WHERE id = :id AND status = \'Active\' LIMIT 1');
    $a->execute([':id' => $assignAgent]);
    $agent = $a->fetch();
    if (!$agent) {
        ciq_error('not_found', 'assigned agent not found', 404);
    }
    $assignOffice = $agent['office_id'];
    $assignTeam   = $agent['team_id'];
} elseif ($assignTeam !== null) {
    $t = $pdo->prepare('SELECT id, office_id FROM teams WHERE id = :id LIMIT 1');
    $t->execute([':id' => $assignTeam]);
    $team = $t->fetch();
    if (!$team) {
        ciq_error('not_found', 'assigned team not found', 404);
    }
    $assignOffice = $team['office_id'];
}

$name = $req['name'];
$parts = preg_split('/\s+/', $name, 2);
$firstName = $parts[0] ?? $name;
$lastName  = $parts[1] ?? '';
$now       = gmdate('Y-m-d\TH:i:s\Z');
$today     = substr($now, 0, 10);
$leadId    = Ulid::generate();

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO users (
            id, first_name, last_name, name, email, phone, country,
            password_hash, client_password,
            stage, kyc_status, status,
            agent_id, assigned_office_id, assigned_team_id, assigned_by,
            registered_date, created_at, updated_at
         ) VALUES (
            :id, :fn, :ln, :nm, :em, :ph, :co,
            :hash, :cpwd,
            \'New\', \'Not Submitted\', \'Active\',
            :aid, :oid, :tid, :aby,
            :rd, :ts, :ts
         )'
    )->execute([
        ':id'   => $leadId,
        ':fn'   => $firstName,
        ':ln'   => $lastName,
        ':nm'   => $name,
        ':em'   => $req['email'],
        ':ph'   => $req['phone'],
        ':co'   => $req['country'],
        ':hash' => $req['password_hash'],
        ':cpwd' => $req['password_plain'] ?? null,
        ':aid'  => $assignAgent,
        ':oid'  => $assignOffice,
        ':tid'  => $assignTeam,
        ':aby'  => $actor['name'],
        ':rd'   => $today,
        ':ts'   => $now,
    ]);

    $pdo->prepare(
        'INSERT INTO balances (user_id, fiat_minor, fiat_currency,
                               btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
         VALUES (:uid, 0, \'USD\', 0, 0, 0, 0, :ts)'
    )->execute([':uid' => $leadId, ':ts' => $now]);

    $pdo->prepare(
        'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
         VALUES (:id, :uid, NULL, \'New\', :aid, :aname, :ts)'
    )->execute([
        ':id'    => Ulid::generate(),
        ':uid'   => $leadId,
        ':aid'   => $actor['id'],
        ':aname' => $actor['name'],
        ':ts'    => $now,
    ]);

    $codeExpiresAt = gmdate('Y-m-d\TH:i:s\Z', time() + 3600); // 1 hour from now

    $pdo->prepare(
        'UPDATE signup_requests
            SET status = \'approved\',
                verification_code_hash = :vhash,
                code_expires_at = :exp,
                user_id = :uid,
                reviewed_by = :by,
                reviewed_at = :ts,
                updated_at = :ts
          WHERE id = :id'
    )->execute([
        ':vhash' => Password::hash($code),
        ':exp'   => $codeExpiresAt,
        ':uid'   => $leadId,
        ':by'    => $actor['id'],
        ':ts'    => $now,
        ':id'    => $requestId,
    ]);

    AuditLog::record([
        'action'         => 'admin.signup_approve',
        'actor_admin_id' => $actor['id'],
        'target_user_id' => $leadId,
        'after'          => ['signup_request_id' => $requestId, 'email' => $req['email']],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) {
        $pdo->rollBack();
    }
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
