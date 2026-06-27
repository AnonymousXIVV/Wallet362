<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/cards/freeze
 *
 * Admin-side reversible card lock — for fraud response when the customer
 * is unreachable. Toggles Active ↔ Frozen. Refuses on Blocked cards
 * (revoke instead).
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * 200: { ok: true, status: 'Active' | 'Frozen' }
 * 403: caller role not allowed / outside silo
 * 404: user / card not found
 * 409: card is Blocked
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may freeze cards', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$pdo = Db::pdo();
$pdo->beginTransaction();
try {
    $cur = $pdo->prepare('SELECT id, status FROM cards WHERE user_id = :uid LIMIT 1');
    $cur->execute([':uid' => $userId]);
    $card = $cur->fetch();
    if (!$card) {
        $pdo->rollBack();
        ciq_error('not_found', 'no card to freeze', 404);
    }

    $next = match ($card['status']) {
        'Active' => 'Frozen',
        'Frozen' => 'Active',
        default  => null,
    };
    if ($next === null) {
        $pdo->rollBack();
        ciq_error('conflict', 'card is blocked; revoke instead', 409);
    }

    $pdo->prepare('UPDATE cards SET status = :s WHERE id = :id')
        ->execute([':s' => $next, ':id' => $card['id']]);

    AuditLog::record([
        'action'         => 'admin.card_freeze_toggle',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'before'         => ['status' => $card['status']],
        'after'          => ['status' => $next],
    ]);

    $pdo->commit();
    ciq_json(['ok' => true, 'status' => $next]);
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}
