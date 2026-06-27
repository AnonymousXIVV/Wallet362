<?php
declare(strict_types=1);

/**
 * POST /api/client/email/verify
 *
 * Body: { token }
 *
 * Stamps users.email_verified_at on the user the token was bound to. The
 * token may carry a `new_email` payload (set by /api/client/email — the
 * email-change endpoint — when we wire it that way) in which case the
 * user's email itself is rotated atomically with the verify stamp.
 *
 * Anonymous endpoint: callers don't need to be logged in (the token IS
 * the credential — same pattern as a magic link).
 *
 * 200: { ok: true, user: { id, email, email_verified_at } }
 * 401: invalid / expired / already-used token
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\RateLimit;
use CIQ\Lib\Tokens;

RateLimit::check('client.email_verify', 30, 600);

$body        = ciq_json_body();
$publicToken = trim((string)($body['token'] ?? ''));
if ($publicToken === '') ciq_error('bad_request', 'token is required', 400);

$row = Tokens::redeem(Tokens::KIND_EMAIL_VERIFY, $publicToken);
if (!$row || !$row['user_id']) {
    ciq_error('invalid_token', 'verification link is invalid or expired', 401);
}

$payload = is_array($row['payload']) ? $row['payload'] : [];
$newEmail = isset($payload['new_email']) ? strtolower(trim((string)$payload['new_email'])) : null;

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    if ($newEmail !== null && $newEmail !== '') {
        // Email-change verification: dedupe before commit (someone could've
        // taken the address while this token sat in an inbox).
        $dupe = $pdo->prepare(
            'SELECT 1 FROM users WHERE email = :e COLLATE NOCASE AND id != :id LIMIT 1'
        );
        $dupe->execute([':e' => $newEmail, ':id' => $row['user_id']]);
        if ($dupe->fetchColumn() !== false) {
            $pdo->rollBack();
            ciq_error('email_taken', 'that email address is no longer available', 409);
        }
        $pdo->prepare(
            'UPDATE users
                SET email             = :e,
                    email_verified_at = :now,
                    updated_at        = :now
              WHERE id = :id'
        )->execute([':e' => $newEmail, ':now' => $now, ':id' => $row['user_id']]);
    } else {
        $pdo->prepare(
            'UPDATE users
                SET email_verified_at = COALESCE(email_verified_at, :now),
                    updated_at        = :now
              WHERE id = :id'
        )->execute([':now' => $now, ':id' => $row['user_id']]);
    }

    AuditLog::record([
        'action'         => 'client.email_verified',
        'target_user_id' => $row['user_id'],
        'after'          => $newEmail ? ['new_email' => $newEmail] : null,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

$cur = $pdo->prepare('SELECT id, email, email_verified_at FROM users WHERE id = :id');
$cur->execute([':id' => $row['user_id']]);
ciq_json([
    'ok'   => true,
    'user' => $cur->fetch(),
]);
