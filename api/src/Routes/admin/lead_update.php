<?php
declare(strict_types=1);

/**
 * PATCH /api/admin/leads/{id}
 *
 * Update a person row (the unified lead/user record). Editing
 * client_password rehashes password_hash so the new credentials
 * immediately work for client login. Editing email rejects duplicates
 * against the same `users` table.
 *
 * 200 → { lead: {...} }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$leadId = (string)($_GET['lead_id'] ?? '');
if ($leadId === '') ciq_error('bad_request', 'lead id is required', 400);

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$st = $pdo->prepare('SELECT * FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found or has been deleted', 404);

if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('forbidden', 'lead is outside your scope', 403);
}

$body = ciq_json_body();

$scalarMap = [
    'first_name'      => 'first_name',
    'last_name'       => 'last_name',
    'email'           => 'email',
    'phone'           => 'phone',
    'country'         => 'country',
    'country_code'    => 'country_code',
    'stage'           => 'stage',
    'funnel'          => 'funnel',
    'affiliate'       => 'affiliate',
    'client_password' => 'client_password',
];

$set      = [];
$params   = [':id' => $leadId];
$diffBefore = [];
$diffAfter  = [];
$newStage = null;
$newPwd   = null;
$newName  = null;

// Boolean flags handled separately so they accept true/false/1/0.
$tradesFlip = null; // ['from' => 'Trades ON|OFF', 'to' => ...] when toggle changes
if (array_key_exists('trades_enabled', $body)) {
    $raw = $body['trades_enabled'];
    $val = filter_var($raw, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    if ($val === null) ciq_error('bad_request', 'trades_enabled must be a boolean', 400);
    $intVal = $val ? 1 : 0;
    $prevInt = (int)($lead['trades_enabled'] ?? 1);
    $set[] = 'trades_enabled = :trades_enabled';
    $params[':trades_enabled'] = $intVal;
    $diffBefore['trades_enabled'] = $prevInt;
    $diffAfter['trades_enabled']  = $intVal;
    if ($prevInt !== $intVal) {
        $tradesFlip = [
            'from' => $prevInt === 1 ? 'Trades ON' : 'Trades OFF',
            'to'   => $intVal  === 1 ? 'Trades ON' : 'Trades OFF',
        ];
    }
}

$cardsFlip = null; // ['from' => 'Cards ON|OFF', 'to' => ...] when toggle changes
if (array_key_exists('cards_enabled', $body)) {
    $raw = $body['cards_enabled'];
    $val = filter_var($raw, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    if ($val === null) ciq_error('bad_request', 'cards_enabled must be a boolean', 400);
    $intVal = $val ? 1 : 0;
    $prevInt = (int)($lead['cards_enabled'] ?? 1);
    $set[] = 'cards_enabled = :cards_enabled';
    $params[':cards_enabled'] = $intVal;
    $diffBefore['cards_enabled'] = $prevInt;
    $diffAfter['cards_enabled']  = $intVal;
    if ($prevInt !== $intVal) {
        $cardsFlip = [
            'from' => $prevInt === 1 ? 'Cards ON' : 'Cards OFF',
            'to'   => $intVal  === 1 ? 'Cards ON' : 'Cards OFF',
        ];
    }
}

foreach ($scalarMap as $field => $col) {
    if (!array_key_exists($field, $body)) continue;
    $value = $body[$field];

    if (in_array($field, ['phone','country','country_code','funnel','affiliate'], true)) {
        $value = ($value === null || (is_string($value) && trim($value) === '')) ? null : trim((string)$value);
    } else {
        if (!is_string($value)) ciq_error('bad_request', "$field must be a string", 400);
        $value = trim($value);
        if (in_array($field, ['first_name','last_name','email'], true) && $value === '') {
            ciq_error('bad_request', "$field cannot be empty", 400);
        }
    }
    if ($field === 'email' && $value !== null) {
        if (!filter_var($value, FILTER_VALIDATE_EMAIL)) {
            ciq_error('bad_request', 'email is not a valid email address', 400);
        }
        $value = strtolower($value);
        // Duplicate-email guard against the unified table.
        $dupe = $pdo->prepare(
            'SELECT 1 FROM users
              WHERE email = :e COLLATE NOCASE AND id <> :id AND deleted_at IS NULL
              LIMIT 1'
        );
        $dupe->execute([':e' => $value, ':id' => $leadId]);
        if ($dupe->fetchColumn()) {
            ciq_error('email_taken', 'a person with this email already exists', 409);
        }
    }
    if ($field === 'country_code' && $value !== null) {
        $value = strtoupper($value);
    }
    if ($field === 'stage') $newStage = $value;
    if ($field === 'client_password') $newPwd = $value;

    $placeholder = ':' . $col;
    $set[]       = "$col = $placeholder";
    $params[$placeholder] = $value;
    $diffBefore[$col] = $lead[$col];
    $diffAfter[$col]  = $value;
}

// If first_name OR last_name changed, refresh the denormalized `name` too.
$fnNew = array_key_exists('first_name', $body) ? $diffAfter['first_name'] : $lead['first_name'];
$lnNew = array_key_exists('last_name',  $body) ? $diffAfter['last_name']  : $lead['last_name'];
if (array_key_exists('first_name', $body) || array_key_exists('last_name', $body)) {
    $newName = trim(($fnNew ?? '') . ' ' . ($lnNew ?? '')) ?: $lead['email'];
    $set[]            = 'name = :name';
    $params[':name']  = $newName;
}

// If client_password changed, rehash password_hash so credentials work,
// and bump token_version so all existing client sessions are invalidated.
if ($newPwd !== null && $newPwd !== '') {
    $set[]              = 'password_hash = :hp';
    $params[':hp']      = Password::hash($newPwd);
    $set[]              = 'token_version = token_version + 1';
}

// Appointments — stored as a JSON blob (array of objects, max 50 entries).
if (array_key_exists('appointments', $body)) {
    $appts = $body['appointments'];
    if (!is_array($appts)) {
        ciq_error('bad_request', 'appointments must be an array', 400);
    }
    // Clamp to last 50 entries so the column doesn't grow unbounded.
    $appts = array_values(array_slice($appts, -50));
    $apptJson = json_encode($appts, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    $set[]                        = 'appointments = :appointments';
    $params[':appointments']      = $apptJson;
    $diffBefore['appointments']   = $lead['appointments'] ?? '[]';
    $diffAfter['appointments']    = $apptJson;
}

$now      = gmdate('Y-m-d\TH:i:s\Z');
$today    = substr($now, 0, 10);
$comment  = isset($body['comment']) ? trim((string)$body['comment']) : '';
$wantsCmt = $comment !== '';

if ($wantsCmt) {
    $set[]                          = 'last_comment_date = :lcd';
    $params[':lcd']                 = $today;
    $diffAfter['last_comment_date'] = $today;
    $diffBefore['last_comment_date'] = $lead['last_comment_date'];
}

if ($set === []) {
    ciq_error('bad_request', 'no updatable fields supplied', 400);
}

$set[]              = 'updated_at = :ts';
$params[':ts']      = $now;

$pdo->beginTransaction();
try {
    $pdo->prepare("UPDATE users SET " . implode(', ', $set) . " WHERE id = :id")
        ->execute($params);

    $stageActuallyChanged = $newStage !== null && $newStage !== $lead['stage'];
    if ($stageActuallyChanged) {
        $pdo->prepare(
            'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
             VALUES (:id, :uid, :from, :to, :aid, :aname, :ts)'
        )->execute([
            ':id'    => Ulid::generate(),
            ':uid'   => $leadId,
            ':from'  => $lead['stage'],
            ':to'    => $newStage,
            ':aid'   => $actor['id'],
            ':aname' => $actor['name'],
            ':ts'    => $now,
        ]);
    }

    // Audit-trail row whenever the Trades toggle is flipped. Encoded into the
    // existing user_status_history table using the sentinel labels
    // "Trades ON" / "Trades OFF" so the lead-profile timeline picks it up
    // automatically with no schema change.
    if ($tradesFlip !== null) {
        $pdo->prepare(
            'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
             VALUES (:id, :uid, :from, :to, :aid, :aname, :ts)'
        )->execute([
            ':id'    => Ulid::generate(),
            ':uid'   => $leadId,
            ':from'  => $tradesFlip['from'],
            ':to'    => $tradesFlip['to'],
            ':aid'   => $actor['id'],
            ':aname' => $actor['name'],
            ':ts'    => $now,
        ]);
    }

    // Same audit-trail trick for the Cards toggle.
    if ($cardsFlip !== null) {
        $pdo->prepare(
            'INSERT INTO user_status_history (id, user_id, from_stage, to_stage, by_admin_id, by_name, created_at)
             VALUES (:id, :uid, :from, :to, :aid, :aname, :ts)'
        )->execute([
            ':id'    => Ulid::generate(),
            ':uid'   => $leadId,
            ':from'  => $cardsFlip['from'],
            ':to'    => $cardsFlip['to'],
            ':aid'   => $actor['id'],
            ':aname' => $actor['name'],
            ':ts'    => $now,
        ]);
    }

    if ($wantsCmt) {
        $pdo->prepare(
            'INSERT INTO user_comments (id, user_id, text, by_admin_id, by_name, created_at)
             VALUES (:id, :uid, :tx, :aid, :aname, :ts)'
        )->execute([
            ':id'    => Ulid::generate(),
            ':uid'   => $leadId,
            ':tx'    => $comment,
            ':aid'   => $actor['id'],
            ':aname' => $actor['name'],
            ':ts'    => $now,
        ]);
    }

    AuditLog::record([
        'action'         => 'admin.lead_update',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => $diffBefore,
        'after'          => $diffAfter + ($wantsCmt ? ['comment' => $comment] : []),
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
