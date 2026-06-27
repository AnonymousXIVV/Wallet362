<?php
declare(strict_types=1);

/**
 * POST /api/admin/login
 *
 * Body:    { "email": "...", "password": "..." }
 * 200:     { token, expires_in, csrf, admin: {...} }
 * 400:     missing/invalid body
 * 401:     unknown email or wrong password (no leak which one)
 * 403:     account disabled / suspended
 * 429:     rate limited
 *
 * Always burns ~bcrypt time even on unknown email, so the response time
 * doesn't reveal whether an address is registered.
 *
 * Phase 3 additions: cookie + CSRF issuance, per-IP rate limit.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\GeoIp;
use CIQ\Jwt;
use CIQ\Lib\Cookies;
use CIQ\Lib\Csrf;
use CIQ\Lib\RateLimit;
use CIQ\Password;

const CIQ_ADMIN_JWT_TTL = 8 * 3600;   // 8 hours
const CIQ_DUMMY_HASH = '$2y$12$abcdefghijklmnopqrstuuMh1Z6iC2A0jKj1G2f1yQ6x6h7H3JcG';

RateLimit::check('admin.login', 20, 300);

$body = ciq_json_body();
$email    = strtolower(trim((string)($body['email']    ?? '')));
$password =                       (string)($body['password'] ?? '');

if ($email === '' || $password === '') {
    ciq_error('bad_request', 'email and password are required', 400);
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'email is not valid', 400);
}

RateLimit::check('admin.login.email', 10, 300, "email:$email");

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, name, email, password_hash, role, office_id, team_id, status
       FROM admins
      WHERE email = :email COLLATE NOCASE
      LIMIT 1'
);
$stmt->execute([':email' => $email]);
$admin = $stmt->fetch();

$hashToCheck = $admin['password_hash'] ?? CIQ_DUMMY_HASH;
$passwordOk  = Password::verify($password, $hashToCheck);

if (!$admin || !$passwordOk) {
    AuditLog::record([
        'action'     => 'admin.login.failed',
        'actor_role' => 'unknown',
        'after'      => ['email' => $email, 'reason' => $admin ? 'bad_password' : 'unknown_email'],
    ]);
    ciq_error('invalid_credentials', 'email or password is incorrect', 401);
}

if ($admin['status'] !== 'Active') {
    AuditLog::record([
        'action'         => 'admin.login.blocked',
        'actor_admin_id' => $admin['id'],
        'actor_role'     => $admin['role'],
        'after'          => ['status' => $admin['status']],
    ]);
    ciq_error('account_disabled', 'this account is not active', 403);
}

if (Password::needsRehash($admin['password_hash'])) {
    $pdo->prepare('UPDATE admins SET password_hash = :h WHERE id = :id')
        ->execute([':h' => Password::hash($password), ':id' => $admin['id']]);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->prepare('UPDATE admins SET last_login_at = :t WHERE id = :id')
    ->execute([':t' => $now, ':id' => $admin['id']]);

$token = Jwt::sign(
    [
        'sub'       => $admin['id'],
        'role'      => $admin['role'],
        'office_id' => $admin['office_id'],
        'team_id'   => $admin['team_id'],
        'name'      => $admin['name'],
    ],
    Jwt::AUD_ADMIN,
    CIQ_ADMIN_JWT_TTL
);

// Phase-3 cookie + CSRF issuance.
Cookies::setJwt(Cookies::ADMIN_JWT, $token, CIQ_ADMIN_JWT_TTL);
$csrf = Csrf::newToken();
Cookies::setCsrf($csrf, Csrf::TTL_SECONDS);

AuditLog::record([
    'action'         => 'admin.login.success',
    'actor_admin_id' => $admin['id'],
    'actor_role'     => $admin['role'],
]);

// Record the session for live presence tracking.
try {
    $parts = explode('.', $token);
    $pad   = strlen($parts[1]) % 4;
    $jti   = json_decode(base64_decode(strtr($parts[1] . ($pad ? str_repeat('=', 4 - $pad) : ''), '-_', '+/')), true)['jti'] ?? '';
    if ($jti !== '') {
        $ip  = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1')[0]);
        $geo = GeoIp::lookup($ip);
        Db::pdo()->prepare(
            "INSERT OR IGNORE INTO sessions
                (user_type, admin_id, session_key, ip, user_agent,
                 country, country_code, city, region, lat, lon,
                 logged_in_at, last_seen_at)
             VALUES ('admin', :aid, :key, :ip, :ua, :co, :cc, :ci, :re, :lat, :lon, :ts, :ts)"
        )->execute([
            ':aid' => $admin['id'],
            ':key' => hash('sha256', $jti),
            ':ip'  => $ip,
            ':ua'  => substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512),
            ':co'  => $geo['country'],      ':cc' => $geo['country_code'],
            ':ci'  => $geo['city'],         ':re' => $geo['region'],
            ':lat' => $geo['lat'],          ':lon' => $geo['lon'],
            ':ts'  => time(),
        ]);
    }
} catch (\Throwable) {}

unset($admin['password_hash']);
$admin['last_login_at'] = $now;

ciq_json([
    'token'      => $token,
    'token_type' => 'Bearer',
    'expires_in' => CIQ_ADMIN_JWT_TTL,
    'csrf'       => $csrf,
    'admin'      => $admin,
]);
