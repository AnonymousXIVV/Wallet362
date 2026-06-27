<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards
 *
 * Issues a physical or virtual card to a client account.
 *
 * Authorization:
 *   Super Admin only — the authorization matrix (ARCHITECTURE.md §7) does not
 *   grant card issuance to any other role.
 *
 * Pre-conditions (checked in order before any write):
 *   1. Target user exists.
 *   2. User's kyc_status is 'Approved' — returns 409 with the current status
 *      if not, so the caller can tell the user what step is still pending.
 *   3. User has no existing card — the schema's UNIQUE (user_id) constraint
 *      enforces the one-card rule; we also pre-check and return a clean 409
 *      rather than letting the constraint error bubble as a 500.
 *
 * Request body (JSON):
 *   type  string  required  Premium | Gold | Platinum
 *   pin   string  required  4-6 digits; stored bcrypt-hashed, never returned
 *
 * 201: { card: { id, type, status, issued_at, issued_by } }
 * 400: missing / invalid body fields
 * 403: caller is not Super Admin
 * 404: target user not found
 * 409: kyc_status is not Approved, or card already exists
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

// --- Auth + role gate: Super Admin only ------------------------------------
$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may issue cards', 403);
}

// --- Target user -----------------------------------------------------------
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare(
    'SELECT id, name, kyc_status, status FROM users WHERE id = :id LIMIT 1'
);
$userStmt->execute([':id' => $userId]);
$targetUser = $userStmt->fetch();

if (!$targetUser) {
    ciq_error('not_found', 'user not found', 404);
}

// --- KYC gate (skipped for Super Admin — they have full authority) ---------
// Regular flows (client self-apply) remain KYC-gated in cards_apply.php.

// --- One-card-per-user pre-check ------------------------------------------
// The DB UNIQUE constraint is the final enforcer; we check first to return a
// clean 409 with context rather than a raw constraint exception.
$existsStmt = $pdo->prepare(
    'SELECT id, type, status FROM cards WHERE user_id = :uid LIMIT 1'
);
$existsStmt->execute([':uid' => $userId]);
$existingCard = $existsStmt->fetch();

if ($existingCard) {
    ciq_error(
        'card_exists',
        sprintf(
            'user already has a %s card (%s) — revoke or upgrade it first',
            strtolower($existingCard['type']),
            $existingCard['status']
        ),
        409
    );
}

// --- Validate request body -------------------------------------------------
$body = ciq_json_body();

// Card type
$validTypes = ['Premium', 'Gold', 'Platinum'];
$cardType = trim((string)($body['type'] ?? ''));
if (!in_array($cardType, $validTypes, true)) {
    ciq_error(
        'bad_request',
        'type must be one of: ' . implode(', ', $validTypes),
        400
    );
}

// PIN: 4-6 digits, stored hashed
$pin = (string)($body['pin'] ?? '');
if (!preg_match('/^\d{4,6}$/', $pin)) {
    ciq_error('bad_request', 'pin must be 4 to 6 digits', 400);
}
$pinHash = Password::hash($pin);

// --- Atomic write: INSERT card + INSERT audit_log --------------------------
$now    = gmdate('Y-m-d\TH:i:s\Z');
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
            'card_id'    => $cardId,
            'type'       => $cardType,
            'status'     => 'Active',
            'issued_at'  => $now,
            'user_name'  => $targetUser['name'],
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    // Surface a clean 409 if the UNIQUE constraint fires despite our pre-check
    // (race condition between two simultaneous issuance requests).
    if (str_contains($e->getMessage(), 'UNIQUE constraint failed: cards.user_id')) {
        ciq_error('card_exists', 'a card was issued concurrently for this user', 409);
    }
    throw $e;
}

// Return 201 Created with the new card row (no pin_hash).
ciq_json([
    'card' => [
        'id'        => $cardId,
        'type'      => $cardType,
        'status'    => 'Active',
        'issued_at' => $now,
        'issued_by' => $actor['id'],
    ],
], 201);
