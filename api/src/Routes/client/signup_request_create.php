<?php
declare(strict_types=1);

/**
 * POST /api/client/signup-request
 *
 * Submits a registration request for superadmin approval (does not create a session).
 */

use CIQ\Db;
use CIQ\Lib\AdminNotify;
use CIQ\Lib\RateLimit;
use CIQ\Password;
use CIQ\Ulid;

if (!function_exists('mb_strlen')) {
    function mb_strlen(string $string, ?string $encoding = null): int
    {
        return strlen($string);
    }
}

const CIQ_SIGNUP_PW_MIN = 8;

RateLimit::check('client.signup_request', 8, 600);

$body = ciq_json_body();
$name     = trim((string)($body['name'] ?? ''));
$email    = strtolower(trim((string)($body['email'] ?? '')));
$password = (string)($body['password'] ?? '');
$phone    = trim((string)($body['phone'] ?? '')) ?: null;
$country  = trim((string)($body['country'] ?? '')) ?: null;

if ($name === '' || $email === '' || $password === '') {
    ciq_error('bad_request', 'name, email, and password are required', 400);
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'email is not valid', 400);
}
if (mb_strlen($password) < CIQ_SIGNUP_PW_MIN) {
    ciq_error('bad_request', 'password must be at least ' . CIQ_SIGNUP_PW_MIN . ' characters', 400);
}
if (mb_strlen($name) > 120) {
    ciq_error('bad_request', 'name is too long', 400);
}

$pdo = Db::pdo();

$existingUser = $pdo->prepare(
    'SELECT 1 FROM users WHERE email = :email COLLATE NOCASE AND deleted_at IS NULL LIMIT 1'
);
$existingUser->execute([':email' => $email]);
if ($existingUser->fetchColumn() !== false) {
    ciq_error('email_taken', 'an account with this email already exists', 409);
}

$open = $pdo->prepare(
    "SELECT id, status FROM signup_requests
      WHERE email = :email COLLATE NOCASE
        AND status IN ('pending', 'approved')
      ORDER BY created_at DESC LIMIT 1"
);
$open->execute([':email' => $email]);
$prev = $open->fetch();
if ($prev) {
    if ($prev['status'] === 'pending') {
        ciq_json([
            'ok'      => true,
            'status'  => 'pending',
            'message' => 'Your registration is already under review. We will email you when your account is ready.',
        ]);
    }
    ciq_json([
        'ok'      => true,
        'status'  => 'approved',
        'message' => 'Your account has been approved. Enter the verification code we sent to your email to sign in.',
        'needs_verification' => true,
    ]);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$id  = Ulid::generate();
$parts = preg_split('/\s+/', $name, 2);
$firstName = $parts[0] ?? $name;
$lastName  = $parts[1] ?? '';

$pdo->prepare(
    'INSERT INTO signup_requests
        (id, name, email, password_hash, password_plain, phone, country, status,
         rejection_code, rejection_message, verification_code_hash,
         user_id, reviewed_by, reviewed_at, created_at, updated_at)
     VALUES
        (:id, :name, :email, :hash, :plain, :phone, :country, \'pending\',
         NULL, NULL, NULL,
         NULL, NULL, NULL, :now, :now)'
)->execute([
    ':id'    => $id,
    ':name'  => $name,
    ':email' => $email,
    ':hash'  => Password::hash($password),
    ':plain' => $password,
    ':phone' => $phone,
    ':country' => $country,
    ':now'   => $now,
]);

AdminNotify::emitToSuperAdmins(
    'signup_request',
    'New client registration',
    "{$name} ({$email}) requested access.",
    'signup_request',
    $id
);

ciq_json([
    'ok'      => true,
    'status'  => 'pending',
    'message' => 'Thank you. Your registration has been submitted and is being reviewed. You will receive an email when your account is ready.',
], 201);
