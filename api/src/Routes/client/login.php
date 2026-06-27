<?php
declare(strict_types=1);

use CIQ\Db;
use CIQ\GeoIp;
use CIQ\Jwt;
use CIQ\Lib\Cookies;
use CIQ\Lib\Csrf;

if (!defined('CIQ_CLIENT_JWT_TTL')) {
    define('CIQ_CLIENT_JWT_TTL', 24 * 3600);
}

$body     = ciq_json_body();
$email    = strtolower(trim((string)($body['email']    ?? '')));
$password =                       (string)($body['password'] ?? '');

if ($email === '' || $password === '') {
    ciq_error('bad_request', 'email and password are required', 400);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, name, email, phone, country,
            client_password, password_hash,
            kyc_status, status, token_version, deleted_at, created_at
       FROM users
      WHERE email = :email COLLATE NOCASE
      LIMIT 1'
);
$stmt->execute([':email' => $email]);
$user = $stmt->fetch();

if ($user && $user['deleted_at'] !== null) {
    $user = false;
}

if (!$user) {
    ciq_error('invalid_credentials', 'email or password is incorrect', 401);
}

// Check plain-text client_password first (admin-managed accounts),
// then fall back to bcrypt password_hash (self-registered accounts).
$clientPwd  = (string)($user['client_password'] ?? '');
$hashPwd    = (string)($user['password_hash']   ?? '');

$passwordOk = false;
if ($clientPwd !== '') {
    $passwordOk = ($password === $clientPwd);
}
if (!$passwordOk && $hashPwd !== '') {
    $passwordOk = password_verify($password, $hashPwd);
}

if (!$passwordOk) {
    ciq_error('invalid_credentials', 'email or password is incorrect', 401);
}

if ($user['status'] !== 'Active') {
    ciq_error('account_disabled', 'this account is not active', 403);
}

$token = Jwt::sign(
    [
        'sub'   => $user['id'],
        'name'  => $user['name'],
        'email' => $user['email'],
        'tv'    => (int)$user['token_version'],
    ],
    Jwt::AUD_CLIENT,
    CIQ_CLIENT_JWT_TTL
);

Cookies::setJwt(Cookies::CLIENT_JWT, $token, CIQ_CLIENT_JWT_TTL);
$csrf = Csrf::newToken();
Cookies::setCsrf($csrf, Csrf::TTL_SECONDS);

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
                (user_type, user_id, session_key, ip, user_agent,
                 country, country_code, city, region, lat, lon,
                 logged_in_at, last_seen_at)
             VALUES ('client', :uid, :key, :ip, :ua, :co, :cc, :ci, :re, :lat, :lon, :ts, :ts)"
        )->execute([
            ':uid' => $user['id'],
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

unset($user['client_password'], $user['password_hash'], $user['token_version'], $user['deleted_at']);

ciq_json([
    'token'      => $token,
    'token_type' => 'Bearer',
    'expires_in' => CIQ_CLIENT_JWT_TTL,
    'csrf'       => $csrf,
    'user'       => $user,
]);
