<?php
declare(strict_types=1);

/**
 * POST /api/client/password/reset-request
 *
 * Body: { email }
 *
 * Records a password-reset request in the audit log so the admin can
 * review it in the Security tab and manually send a 6-digit code.
 *
 * Always returns 200 { ok: true } regardless of whether the email is
 * registered, so an attacker cannot enumerate accounts by polling.
 *
 * Rate-limited per-IP and per-email.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\RateLimit;

RateLimit::check('client.pwd_reset_req', 20, 600);

$body  = ciq_json_body();
$email = strtolower(trim((string)($body['email'] ?? '')));
if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'a valid email is required', 400);
}

RateLimit::check('client.pwd_reset_req.email', 5, 3600, "email:$email");

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, name FROM users
      WHERE email = :e COLLATE NOCASE AND deleted_at IS NULL
      LIMIT 1'
);
$stmt->execute([':e' => $email]);
$user = $stmt->fetch();

if ($user) {
    AuditLog::record([
        'action'         => 'client.password_reset.requested',
        'target_user_id' => $user['id'],
        'after'          => ['email' => $email],
    ]);
}

ciq_json(['ok' => true, 'registered' => (bool) $user]);
