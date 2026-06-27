<?php
declare(strict_types=1);

/**
 * POST /api/client/email/verify/resend
 *
 * Re-issues an email-verification token for the authenticated user. No-op
 * (returns 200 ok) if the email is already verified.
 *
 * Heavily rate-limited per-user.
 */

use CIQ\Lib\Mailer;
use CIQ\Lib\RateLimit;
use CIQ\Lib\Tokens;
use CIQ\Middleware\AuthGuard;

const CIQ_EMAIL_VERIFY_TTL_RESEND = 7 * 24 * 3600;

$user = AuthGuard::requireClient();

RateLimit::check('client.email_verify_resend', 5, 3600, "user:{$user['id']}");

if ($user['email_verified_at'] !== null) {
    ciq_json(['ok' => true, 'already_verified' => true]);
}

[$publicToken, ] = Tokens::issue(Tokens::KIND_EMAIL_VERIFY, CIQ_EMAIL_VERIFY_TTL_RESEND, [
    'user_id' => $user['id'],
]);
$url = Mailer::frontendUrl('/verify-email', ['token' => $publicToken]);
Mailer::deliver($user['email'], 'Verify your Chain-IQ email',
    "Click to verify: $url",
    ['kind' => 'email_verify', 'user_id' => $user['id']]
);

$response = ['ok' => true];
if (Mailer::devReturnTokens()) {
    $response['dev_token'] = $publicToken;
    $response['dev_url']   = $url;
}

ciq_json($response);
