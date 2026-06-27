<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/upgrade
 *
 * Architecture §9.2 — "delete-then-insert in one transaction" tier change.
 * The cards.user_id UNIQUE constraint means we can't have two rows for the
 * same user, so the only way to change tier is to drop the existing card
 * and immediately issue a new one. The PIN may be carried forward (default)
 * or rotated by passing a new `pin` in the body.
 *
 * Authorization: Super Admin only (matches card_issue.php).
 *
 * Body:
 *   type  string  required  Premium | Gold | Platinum (must differ from current)
 *   pin   string  optional  4..6 digits — if absent, current pin_hash is reused
 *
 * 200: { card: { id, type, status, issued_at, issued_by, previous_card_id } }
 * 400: missing/invalid body
 * 403: caller not Super Admin
 * 404: user has no card to upgrade
 * 409: requested type same as current, or current card is Blocked
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may upgrade cards', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$pdo = Db::pdo();

$userStmt = $pdo->prepare('SELECT id, name FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$userStmt->execute([':id' => $userId]);
$user = $userStmt->fetch();
if (!$user) ciq_error('not_found', 'user not found', 404);

$cur = $pdo->prepare('SELECT id, type, status, pin_hash, issued_at FROM cards WHERE user_id = :uid LIMIT 1');
$cur->execute([':uid' => $userId]);
$current = $cur->fetch();
if (!$current) ciq_error('not_found', 'user has no card to upgrade', 404);

if ($current['status'] === 'Blocked') {
    ciq_error('conflict', 'card is blocked; revoke or unblock before upgrading', 409);
}

$body = ciq_json_body();
$validTypes = ['Premium', 'Gold', 'Platinum'];
$cardType = trim((string)($body['type'] ?? ''));
if (!in_array($cardType, $validTypes, true)) {
    ciq_error('bad_request', 'type must be one of: ' . implode(', ', $validTypes), 400);
}
if ($cardType === $current['type']) {
    ciq_error('conflict', "user already has a {$cardType} card", 409);
}

// Optional PIN rotation. If absent, carry the current pin_hash forward
// (so the customer's PIN keeps working through the upgrade).
$pinHash = $current['pin_hash'];
if (isset($body['pin']) && $body['pin'] !== '') {
    $pin = (string)$body['pin'];
    if (!preg_match('/^\d{4,6}$/', $pin)) {
        ciq_error('bad_request', 'pin must be 4 to 6 digits', 400);
    }
    $pinHash = Password::hash($pin);
}

$now    = gmdate('Y-m-d\TH:i:s\Z');
$cardId = Ulid::generate();

$pdo->beginTransaction();
try {
    $pdo->prepare('DELETE FROM cards WHERE id = :id')
        ->execute([':id' => $current['id']]);

    $pdo->prepare(
        'INSERT INTO cards (id, user_id, type, pin_hash, status, issued_by, issued_at)
         VALUES (:id, :uid, :type, :ph, :status, :by, :at)'
    )->execute([
        ':id'     => $cardId,
        ':uid'    => $userId,
        ':type'   => $cardType,
        ':ph'     => $pinHash,
        ':status' => 'Active',
        ':by'     => $actor['id'],
        ':at'     => $now,
    ]);

    AuditLog::record([
        'action'         => 'admin.card_upgrade',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'before'         => ['card_id' => $current['id'], 'type' => $current['type'], 'status' => $current['status']],
        'after'          => ['card_id' => $cardId, 'type' => $cardType, 'status' => 'Active', 'pin_rotated' => $pinHash !== $current['pin_hash']],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'card' => [
        'id'                => $cardId,
        'type'              => $cardType,
        'status'            => 'Active',
        'issued_at'         => $now,
        'issued_by'         => $actor['id'],
        'previous_card_id'  => $current['id'],
        'previous_type'     => $current['type'],
    ],
]);
