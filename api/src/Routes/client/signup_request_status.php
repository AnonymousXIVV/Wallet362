<?php
declare(strict_types=1);

/**
 * GET /api/client/signup-request/status?email=
 */

use CIQ\Db;
use CIQ\Lib\RateLimit;

RateLimit::check('client.signup_status', 30, 300);

$email = strtolower(trim((string)($_GET['email'] ?? '')));
if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'valid email query parameter is required', 400);
}

$pdo = Db::pdo();
$st = $pdo->prepare(
    'SELECT status, rejection_code, rejection_message
       FROM signup_requests
      WHERE email = :email COLLATE NOCASE
      ORDER BY created_at DESC LIMIT 1'
);
$st->execute([':email' => $email]);
$row = $st->fetch();

if (!$row) {
    ciq_json(['status' => 'none']);
}

$payload = ['status' => $row['status']];
if ($row['status'] === 'rejected') {
    $payload['rejection_code']    = $row['rejection_code'];
    $payload['rejection_message'] = $row['rejection_message']
        ?: 'Your registration could not be completed at this time.';
}
if ($row['status'] === 'approved') {
    $payload['needs_verification'] = true;
    $payload['message'] = 'Enter the verification code sent to your email to activate your account.';
}
if ($row['status'] === 'pending') {
    $payload['message'] = 'Your registration is still under review.';
}

ciq_json($payload);
