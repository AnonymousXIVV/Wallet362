<?php
declare(strict_types=1);

/**
 * POST /api/client/activate
 *
 * Body: { token, new_password }
 *
 * Anonymous endpoint — used by a freshly converted lead to set their first
 * real password. On success returns a logged-in session cookie + JWT
 * exactly like /api/client/login does, so the SPA can drop the user
 * straight into the dashboard.
 *
 * Side effects:
 *   - Sets users.password_hash
 *   - Stamps users.email_verified_at (the activation link itself proves
 *     the user controls the email)
 *   - Marks token used
 *   - Bumps token_version (defensive — kills any stale session)
 *
 * 200: { ok: true, token, csrf, expires_in, user }
 * 401: invalid / expired / used token
 * 400: bad password
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Jwt;
use CIQ\Lib\Cookies;
use CIQ\Lib\Csrf;
use CIQ\Lib\RateLimit;
use CIQ\Lib\Tokens;
use CIQ\Password;

if (!defined('CIQ_CLIENT_JWT_TTL')) {
    define('CIQ_CLIENT_JWT_TTL', 24 * 3600);
}

RateLimit::check('client.activate', 30, 600);

$body         = ciq_json_body();
$publicToken  = trim((string)($body['token'] ?? ''));
$newPassword  = (string)($body['new_password'] ?? '');

if ($publicToken === '' || $newPassword === '') {
    ciq_error('bad_request', 'token and new_password are required', 400);
}
if (mb_strlen($newPassword) < 8) {
    ciq_error('bad_request', 'new_password must be at least 8 characters', 400);
}

$row = Tokens::redeem(Tokens::KIND_LEAD_ACTIVATE, $publicToken);
if (!$row || !$row['user_id']) {
    ciq_error('invalid_token', 'activation link is invalid or expired', 401);
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE users
            SET password_hash      = :h,
                email_verified_at  = COALESCE(email_verified_at, :now),
                token_version      = token_version + 1,
                updated_at         = :now
          WHERE id = :id'
    )->execute([
        ':h'   => Password::hash($newPassword),
        ':now' => $now,
        ':id'  => $row['user_id'],
    ]);

    Tokens::revokeAllForUser(Tokens::KIND_LEAD_ACTIVATE, $row['user_id']);

    AuditLog::record([
        'action'         => 'client.activated',
        'target_user_id' => $row['user_id'],
        'after'          => ['lead_id' => $row['lead_id']],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

$user = $pdo->prepare(
    'SELECT id, name, email, phone, country, kyc_status, status, token_version, created_at
       FROM users WHERE id = :id LIMIT 1'
);
$user->execute([':id' => $row['user_id']]);
$u = $user->fetch();

$token = Jwt::sign(
    ['sub' => $u['id'], 'name' => $u['name'], 'email' => $u['email'], 'tv' => (int)$u['token_version']],
    Jwt::AUD_CLIENT,
    CIQ_CLIENT_JWT_TTL
);
Cookies::setJwt(Cookies::CLIENT_JWT, $token, CIQ_CLIENT_JWT_TTL);
$csrf = Csrf::newToken();
Cookies::setCsrf($csrf, Csrf::TTL_SECONDS);

unset($u['token_version']);

ciq_json([
    'ok'         => true,
    'token'      => $token,
    'csrf'       => $csrf,
    'token_type' => 'Bearer',
    'expires_in' => CIQ_CLIENT_JWT_TTL,
    'user'       => $u,
]);
