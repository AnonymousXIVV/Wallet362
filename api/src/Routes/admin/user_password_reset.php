<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/password-reset
 *
 * Admin-initiated password reset — issues a one-shot token the admin can
 * relay to the customer (verbally, over a secure chat, etc.). Does NOT
 * change the password directly: the customer still picks it through the
 * standard /api/client/password/reset endpoint.
 *
 * Also bumps token_version, killing every existing session for the account
 * — so a leaked password is contained the moment the admin clicks reset.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * 200: { ok: true, token, url, expires_at }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\Mailer;
use CIQ\Lib\Tokens;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

const CIQ_ADMIN_PWD_RESET_TTL = 24 * 3600;   // longer (24h) — admin-relayed

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may reset client passwords', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Bump token_version so any active session dies immediately.
    $pdo->prepare(
        'UPDATE users SET token_version = token_version + 1, updated_at = :now WHERE id = :id'
    )->execute([':now' => $now, ':id' => $userId]);

    [$publicToken, ] = Tokens::issue(Tokens::KIND_PASSWORD_RESET, CIQ_ADMIN_PWD_RESET_TTL, [
        'user_id'          => $userId,
        'created_by_admin' => $actor['id'],
    ]);

    AuditLog::record([
        'action'         => 'admin.user_password_reset',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

$url = Mailer::frontendUrl('/reset-password', ['token' => $publicToken]);
Mailer::deliver($user['email'], 'Chain-IQ password reset (admin-initiated)',
    "Your account manager initiated a password reset. Set a new password: $url",
    ['kind' => 'admin_password_reset', 'user_id' => $userId, 'admin_id' => $actor['id']]
);

ciq_json([
    'ok'         => true,
    'token'      => $publicToken,
    'url'        => $url,
    'expires_at' => gmdate('Y-m-d\TH:i:s\Z', time() + CIQ_ADMIN_PWD_RESET_TTL),
]);
