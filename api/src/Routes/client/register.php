<?php
declare(strict_types=1);

/**
 * POST /api/client/register
 *
 * Body:
 *   { "name": "...", "email": "...", "password": "...",
 *     "phone": "...", "country": "..." }   // phone, country optional
 *
 * 201: { token, expires_in, csrf, user, email_verify? }
 * 400: missing/invalid fields
 * 409: email already in use
 * 429: rate limited
 *
 * Creates the `users` row AND a zero-balance `balances` row in one
 * transaction so a user can never exist without a wallet record.
 *
 * Phase 3 additions:
 *   - Per-IP register rate limit
 *   - Auto-issue email verification token; URL written to mail.log and
 *     (in dev) returned in the response so the SPA can guide the user.
 *   - Sets cookie + CSRF pair like login does.
 */

use CIQ\Db;
use CIQ\Jwt;
use CIQ\Lib\Cookies;
use CIQ\Lib\Csrf;
use CIQ\Lib\Mailer;
use CIQ\Lib\RateLimit;
use CIQ\Lib\Tokens;
use CIQ\Password;
use CIQ\Ulid;

const CIQ_CLIENT_JWT_TTL = 24 * 3600;   // 24 hours
const CIQ_PASSWORD_MIN   = 8;
const CIQ_EMAIL_VERIFY_TTL = 7 * 24 * 3600;  // 7 days

RateLimit::check('client.register', 10, 600);

$body = ciq_json_body();
$name     = trim((string)($body['name']     ?? ''));
$email    = strtolower(trim((string)($body['email'] ?? '')));
$password =                       (string)($body['password'] ?? '');
$phone    = trim((string)($body['phone']    ?? '')) ?: null;
$country  = trim((string)($body['country']  ?? '')) ?: null;

if ($name === '' || $email === '' || $password === '') {
    ciq_error('bad_request', 'name, email, and password are required', 400);
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'email is not valid', 400);
}
if (mb_strlen($password) < CIQ_PASSWORD_MIN) {
    ciq_error('bad_request', 'password must be at least ' . CIQ_PASSWORD_MIN . ' characters', 400);
}
if (mb_strlen($name) > 120) {
    ciq_error('bad_request', 'name is too long', 400);
}

$pdo = Db::pdo();

// Both an active row AND a soft-deleted row block re-registration with the
// same address; a soft-deleted account can be restored by an admin instead.
$dupe = $pdo->prepare('SELECT 1 FROM users WHERE email = :email COLLATE NOCASE LIMIT 1');
$dupe->execute([':email' => $email]);
if ($dupe->fetchColumn() !== false) {
    ciq_error('email_taken', 'an account with this email already exists', 409);
}

$id   = Ulid::generate();
$hash = Password::hash($password);
$now  = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'INSERT INTO users (id, name, email, phone, country, password_hash, client_password,
                            kyc_status, status, agent_id, created_at, updated_at)
         VALUES (:id, :name, :email, :phone, :country, :hash, :cpwd,
                 "Not Submitted", "Active", NULL, :now, :now)'
    )->execute([
        ':id' => $id, ':name' => $name, ':email' => $email,
        ':phone' => $phone, ':country' => $country, ':hash' => $hash,
        ':cpwd' => $password, ':now' => $now,
    ]);

    $pdo->prepare(
        'INSERT INTO balances (user_id, fiat_minor, fiat_currency,
                               btc_sat, eth_wei_e9, usdt_minor, card_minor, updated_at)
         VALUES (:uid, 0, "USD", 0, 0, 0, 0, :now)'
    )->execute([':uid' => $id, ':now' => $now]);

    $pdo->prepare(
        'INSERT INTO notifications (id, user_id, kind, message, read_at, created_at)
         VALUES (:nid, :uid, :kind, :msg, NULL, :now)'
    )->execute([
        ':nid'  => Ulid::generate(),
        ':uid'  => $id,
        ':kind' => 'system',
        ':msg'  => "Welcome to Chain-IQ, {$name}. Verify your email and finish KYC to unlock deposits.",
        ':now'  => $now,
    ]);

    // Email verification token (post-commit safety: still inside the tx so
    // a row never exists without its companion verification token).
    [$verifyToken, ] = Tokens::issue(Tokens::KIND_EMAIL_VERIFY, CIQ_EMAIL_VERIFY_TTL, [
        'user_id' => $id,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// Deliver the verify URL (via mail.log; SMTP swap-in later).
$verifyUrl = Mailer::frontendUrl('/verify-email', ['token' => $verifyToken]);
Mailer::deliver($email, 'Verify your Chain-IQ email', "Click to verify: $verifyUrl", [
    'kind' => 'email_verify', 'user_id' => $id,
]);

$token = Jwt::sign(
    [
        'sub'   => $id,
        'name'  => $name,
        'email' => $email,
        'tv'    => 0,
    ],
    Jwt::AUD_CLIENT,
    CIQ_CLIENT_JWT_TTL
);

Cookies::setJwt(Cookies::CLIENT_JWT, $token, CIQ_CLIENT_JWT_TTL);
$csrf = Csrf::newToken();
Cookies::setCsrf($csrf, Csrf::TTL_SECONDS);

$response = [
    'token'      => $token,
    'token_type' => 'Bearer',
    'expires_in' => CIQ_CLIENT_JWT_TTL,
    'csrf'       => $csrf,
    'user'       => [
        'id'         => $id,
        'name'       => $name,
        'email'      => $email,
        'phone'      => $phone,
        'country'    => $country,
        'kyc_status' => 'Not Submitted',
        'status'     => 'Active',
        'created_at' => $now,
    ],
];
if (Mailer::devReturnTokens()) {
    $response['email_verify'] = ['token' => $verifyToken, 'url' => $verifyUrl];
}

ciq_json($response, 201);
