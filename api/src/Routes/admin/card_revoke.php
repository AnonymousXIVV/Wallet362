<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/revoke
 *
 * Permanently kills the user's card. Snapshot of the card row is preserved
 * in audit_log; the cards row itself is DELETEd because cards.user_id is
 * UNIQUE and we want a future re-issue to succeed without contortions.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * Body:
 *   reason  string  required  free-form (logged in audit_log)
 *
 * 200: { ok: true, revoked_card_id }
 * 400: missing reason
 * 403: caller role not allowed / outside silo
 * 404: user not found, or no card to revoke
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may revoke cards', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$body   = ciq_json_body();
$reason = trim((string)($body['reason'] ?? ''));
if ($reason === '') ciq_error('bad_request', 'reason is required', 400);

$pdo = Db::pdo();
$cur = $pdo->prepare('SELECT id, type, status, issued_at, issued_by FROM cards WHERE user_id = :uid LIMIT 1');
$cur->execute([':uid' => $userId]);
$card = $cur->fetch();
if (!$card) ciq_error('not_found', 'no card to revoke', 404);

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare('DELETE FROM cards WHERE id = :id')->execute([':id' => $card['id']]);

    AuditLog::record([
        'action'         => 'admin.card_revoke',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'before'         => $card,
        'after'          => ['revoked_at' => $now, 'reason' => $reason],
    ]);

    // Notify the customer that their card was killed. The `kind` column has
    // a CHECK constraint limiting values to ('info','security','transaction',
    // 'system') — card lifecycle events ride on 'system' (same as the
    // welcome / card-application notifications).
    $pdo->prepare(
        'INSERT INTO notifications (id, user_id, kind, message, read_at, created_at)
         VALUES (:id, :uid, :k, :m, NULL, :now)'
    )->execute([
        ':id'  => \CIQ\Ulid::generate(),
        ':uid' => $userId,
        ':k'   => 'system',
        ':m'   => "Your {$card['type']} card has been revoked. Reason: {$reason}",
        ':now' => $now,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true, 'revoked_card_id' => $card['id']]);
