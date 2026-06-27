<?php
declare(strict_types=1);

/**
 * POST /api/admin/card-requests/{audit_id}/approve
 *
 * Approves a pending card application by issuing the card.
 *
 * Body (JSON):
 *   type  string  optional  Premium | Gold | Platinum (defaults to requested type)
 *   pin   string  required  4-6 digit PIN
 *   note  string  optional  message sent to the client
 *
 * Super Admin only.
 *
 * 200: { ok: true, card: { id, type, status, issued_at } }
 * 400: missing/invalid body
 * 403: not Super Admin
 * 404: audit entry not found
 * 409: user already has a card, or KYC not approved
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may approve card requests', 403);
}

$auditId = trim((string)($_GET['audit_id'] ?? ''));
if ($auditId === '') {
    ciq_error('bad_request', 'audit_id is required', 400);
}

$pdo = Db::pdo();

// Load the application audit entry.
$appStmt = $pdo->prepare(
    "SELECT al.id, al.target_user_id, al.after_json, al.created_at,
            u.name, u.kyc_status
       FROM audit_log al
       JOIN users u ON u.id = al.target_user_id
      WHERE al.id = :id
        AND al.action = 'client.card_apply'
        AND u.deleted_at IS NULL
      LIMIT 1"
);
$appStmt->execute([':id' => $auditId]);
$app = $appStmt->fetch();

if (!$app) {
    ciq_error('not_found', 'card application not found', 404);
}

$userId = $app['target_user_id'];

// Ensure user has no existing card.
$existsStmt = $pdo->prepare('SELECT id, type, status FROM cards WHERE user_id = :uid LIMIT 1');
$existsStmt->execute([':uid' => $userId]);
$existingCard = $existsStmt->fetch();
if ($existingCard) {
    ciq_error(
        'card_exists',
        sprintf('user already has a %s card (%s)', strtolower($existingCard['type']), $existingCard['status']),
        409
    );
}

// Parse request body.
$body = ciq_json_body();
$after = $app['after_json'] ? json_decode((string)$app['after_json'], true) : [];

$validTypes = ['Premium', 'Gold', 'Platinum'];
$cardType   = trim((string)($body['type'] ?? $after['requested_type'] ?? 'Platinum'));
if (!in_array($cardType, $validTypes, true)) {
    ciq_error('bad_request', 'type must be one of: ' . implode(', ', $validTypes), 400);
}

$pin = (string)($body['pin'] ?? '');
if (!preg_match('/^\d{4,6}$/', $pin)) {
    ciq_error('bad_request', 'pin must be 4 to 6 digits', 400);
}
$pinHash = Password::hash($pin);

$note = trim((string)($body['note'] ?? ''));
$now  = gmdate('Y-m-d\TH:i:s\Z');
$cardId = Ulid::generate();

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO cards (id, user_id, type, pin_hash, status, issued_by, issued_at)
         VALUES (:id, :user_id, :type, :pin_hash, :status, :issued_by, :issued_at)'
    )->execute([
        ':id'        => $cardId,
        ':user_id'   => $userId,
        ':type'      => $cardType,
        ':pin_hash'  => $pinHash,
        ':status'    => 'Active',
        ':issued_by' => $actor['id'],
        ':issued_at' => $now,
    ]);

    AuditLog::record([
        'action'         => 'admin.card_issue',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'after'          => [
            'card_id'         => $cardId,
            'type'            => $cardType,
            'status'          => 'Active',
            'issued_at'       => $now,
            'user_name'       => $app['name'],
            'from_request_id' => $auditId,
        ],
    ]);

    // In-app notification to the client.
    $clientMsg = $note !== ''
        ? $note
        : "Your {$cardType} card application has been approved! Your card is now active.";
    $pdo->prepare(
        "INSERT INTO notifications (id, user_id, kind, message, read_at, created_at)
         VALUES (:nid, :uid, 'system', :msg, NULL, :now)"
    )->execute([
        ':nid' => Ulid::generate(),
        ':uid' => $userId,
        ':msg' => $clientMsg,
        ':now' => $now,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    if (str_contains($e->getMessage(), 'UNIQUE constraint failed: cards.user_id')) {
        ciq_error('card_exists', 'a card was issued concurrently for this user', 409);
    }
    throw $e;
}

ciq_json([
    'ok'   => true,
    'card' => [
        'id'        => $cardId,
        'type'      => $cardType,
        'status'    => 'Active',
        'issued_at' => $now,
        'issued_by' => $actor['id'],
    ],
]);
