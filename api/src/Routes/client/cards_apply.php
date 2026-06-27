<?php
declare(strict_types=1);

/**
 * POST /api/client/cards/apply
 *
 * Lets the client request a card. KYC-gated. The request itself doesn't
 * create a `cards` row — a Super Admin still has to issue it via
 * /api/admin/users/{id}/cards. This endpoint records the application as an
 * audit_log row + an in-app notification + (optionally) a message to the
 * assigned agent so the request shows up in the admin's queue.
 *
 * Body (JSON, all optional):
 *   type     string  Premium | Gold | Platinum     defaults to 'Platinum'
 *   note     string  free-form context (max 500 chars)
 *
 * 200: {
 *   ok: true,
 *   requested_type: 'Platinum',
 *   message: 'Your card application has been submitted...'
 * }
 * 400: invalid body
 * 409: KYC not approved, OR card already exists, OR an application is already
 *      pending (an audit row of action='client.card_apply' exists more recently
 *      than the user's last card was issued/revoked)
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

const CIQ_CARD_APPLY_NOTE_MAX = 500;
const CIQ_CARD_APPLY_TYPES    = ['Premium', 'Gold', 'Platinum'];

$user = AuthGuard::requireClient();

if ($user['kyc_status'] !== 'Approved') {
    ciq_error(
        'kyc_required',
        sprintf('your KYC status is "%s" — please complete verification before applying for a card', $user['kyc_status']),
        409
    );
}

$pdo = Db::pdo();

// One card per user is the schema rule. If they already have one, applying
// again makes no sense — they need an upgrade flow (not built yet).
$exists = $pdo->prepare('SELECT type, status FROM cards WHERE user_id = :uid LIMIT 1');
$exists->execute([':uid' => $user['id']]);
$existing = $exists->fetch();
if ($existing) {
    ciq_error(
        'card_exists',
        sprintf('you already have a %s card (%s)', strtolower($existing['type']), $existing['status']),
        409
    );
}

// Already-pending check: an audit row of action='client.card_apply' for this
// user with no later 'admin.card_issue' or 'client.card_apply_cancel' row.
// (Cancel isn't built yet; the lookup just looks for a more-recent application
// being immediately considered duplicate.)
$pending = $pdo->prepare(
    "SELECT created_at FROM audit_log
      WHERE target_user_id = :uid
        AND action = 'client.card_apply'
      ORDER BY created_at DESC LIMIT 1"
);
$pending->execute([':uid' => $user['id']]);
$lastApplyAt = $pending->fetchColumn();
if ($lastApplyAt) {
    // If the most recent apply has no later issuance, treat as duplicate.
    $issued = $pdo->prepare(
        "SELECT 1 FROM audit_log
          WHERE target_user_id = :uid
            AND action = 'admin.card_issue'
            AND created_at > :ts LIMIT 1"
    );
    $issued->execute([':uid' => $user['id'], ':ts' => $lastApplyAt]);
    if (!$issued->fetchColumn()) {
        ciq_error('apply_pending', 'a card application from you is already pending review', 409);
    }
}

// --- Body validation ------------------------------------------------------
$body = ciq_json_body();
$type = trim((string)($body['type'] ?? 'Platinum'));
if (!in_array($type, CIQ_CARD_APPLY_TYPES, true)) {
    ciq_error('bad_request', 'type must be one of: ' . implode(', ', CIQ_CARD_APPLY_TYPES), 400);
}
$note = isset($body['note']) ? trim((string)$body['note']) : '';
if (mb_strlen($note) > CIQ_CARD_APPLY_NOTE_MAX) {
    ciq_error('bad_request', 'note exceeds ' . CIQ_CARD_APPLY_NOTE_MAX . ' characters', 400);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Audit entry — primary record of the application.
    AuditLog::record([
        'action'         => 'client.card_apply',
        'target_user_id' => $user['id'],
        'after'          => [
            'requested_type' => $type,
            'note'           => $note !== '' ? $note : null,
        ],
    ]);

    // In-app notification so the user can see they did it from the bell.
    $pdo->prepare(
        "INSERT INTO notifications (id, user_id, kind, message, read_at, created_at)
         VALUES (:nid, :uid, 'system', :msg, NULL, :now)"
    )->execute([
        ':nid' => Ulid::generate(),
        ':uid' => $user['id'],
        ':msg' => "Your $type card application has been received and is awaiting review.",
        ':now' => $now,
    ]);

    // Notify the assigned agent (if any) via the chat thread so it pops up
    // in the admin's inbox.
    if (!empty($user['agent_id'])) {
        $pdo->prepare(
            "INSERT INTO messages (id, user_id, agent_id, sender, body, created_at)
             VALUES (:mid, :uid, :aid, 'client', :body, :now)"
        )->execute([
            ':mid'  => Ulid::generate(),
            ':uid'  => $user['id'],
            ':aid'  => $user['agent_id'],
            ':body' => "[card application] requested $type card" . ($note !== '' ? " — note: $note" : ''),
            ':now'  => $now,
        ]);
    }

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

\CIQ\Lib\AdminNotify::emitForUser(
    $user['id'],
    'card_application',
    "Card application from {$user['name']}",
    "Requested {$type}" . ($note !== '' ? " — note: {$note}" : ''),
    'card_application',
    $user['id']
);

ciq_json([
    'ok'             => true,
    'requested_type' => $type,
    'message'        => "Your $type card application has been submitted. You'll be notified once it's been reviewed.",
]);
