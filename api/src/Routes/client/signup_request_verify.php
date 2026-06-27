<?php
declare(strict_types=1);

/**
 * POST /api/client/signup-request/verify
 * Body: { email, code }
 */

use CIQ\Db;
use CIQ\Jwt;
use CIQ\Lib\Cookies;
use CIQ\Lib\Csrf;
use CIQ\Lib\RateLimit;
use CIQ\Password;

if (!function_exists('mb_strlen')) {
    function mb_strlen(string $string, ?string $encoding = null): int
    {
        return strlen($string);
    }
}

if (!defined('CIQ_CLIENT_JWT_TTL')) {
    define('CIQ_CLIENT_JWT_TTL', 24 * 3600);
}

RateLimit::check('client.signup_verify', 20, 600);

$body  = ciq_json_body();
$email = strtolower(trim((string)($body['email'] ?? '')));
$code  = trim((string)($body['code'] ?? ''));

if ($email === '' || $code === '') {
    ciq_error('bad_request', 'email and code are required', 400);
}
if (!preg_match('/^\d{6}$/', $code)) {
    ciq_error('bad_request', 'verification code must be exactly 6 digits', 400);
}

$pdo = Db::pdo();
$st = $pdo->prepare(
    'SELECT id, verification_code_hash, user_id
       FROM signup_requests
      WHERE email = :email COLLATE NOCASE AND status = \'approved\'
      ORDER BY created_at DESC LIMIT 1'
);
$st->execute([':email' => $email]);
$row = $st->fetch();

if (!$row || !$row['verification_code_hash'] || !$row['user_id']) {
    ciq_error('not_ready', 'no approved registration awaiting verification for this email', 400);
}

if ($row['code_expires_at'] !== null && $row['code_expires_at'] < gmdate('Y-m-d\TH:i:s\Z')) {
    ciq_error('code_expired', 'verification code has expired — please contact support for a new code', 410);
}

if (!Password::verify($code, $row['verification_code_hash'])) {
    ciq_error('invalid_code', 'verification code is incorrect', 401);
}

$user = $pdo->prepare(
    'SELECT id, name, email, phone, country, kyc_status, status, token_version, created_at
       FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1'
);
$user->execute([':id' => $row['user_id']]);
$u = $user->fetch();
if (!$u) {
    ciq_error('not_found', 'account not found', 404);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->prepare(
    'UPDATE signup_requests SET status = \'verified\', updated_at = :now WHERE id = :id'
)->execute([':now' => $now, ':id' => $row['id']]);

$pdo->prepare(
    'UPDATE users SET email_verified_at = COALESCE(email_verified_at, :now), updated_at = :now WHERE id = :id'
)->execute([':now' => $now, ':id' => $u['id']]);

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
    'token_type' => 'Bearer',
    'expires_in' => CIQ_CLIENT_JWT_TTL,
    'csrf'       => $csrf,
    'user'       => $u,
]);
