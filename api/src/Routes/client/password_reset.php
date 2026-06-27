<?php
declare(strict_types=1);

/**
 * POST /api/client/password/reset
 *
 * Accepts either:
 *   (a) Legacy URL-token path: { token, new_password }
 *   (b) 6-digit code path:     { email, code, new_password }
 *
 * 200: { ok: true }
 * 400: missing fields, weak password
 * 401: token/code invalid / expired / already used
 *
 * Side effects on success:
 *   - Replaces password_hash
 *   - Bumps token_version (revokes every other JWT — like logout-everywhere)
 *   - Marks the reset token used
 *   - Revokes every other outstanding password_reset token for the user
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\RateLimit;
use CIQ\Lib\Tokens;
use CIQ\Password;

RateLimit::check('client.pwd_reset', 30, 600);

$body        = ciq_json_body();
$newPassword = (string)($body['new_password'] ?? '');

if ($newPassword === '') {
    ciq_error('bad_request', 'new_password is required', 400);
}
if (mb_strlen($newPassword) < 8) {
    ciq_error('bad_request', 'new_password must be at least 8 characters', 400);
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

// ---- Path A: URL token (legacy + URL-link flow) ---------------------------
$publicToken = trim((string)($body['token'] ?? ''));

if ($publicToken !== '') {
    $row = Tokens::redeem(Tokens::KIND_PASSWORD_RESET, $publicToken);
    if (!$row || !$row['user_id']) {
        ciq_error('invalid_token', 'reset link is invalid or has expired', 401);
    }
    $userId = $row['user_id'];

// ---- Path B: email + 6-digit code ----------------------------------------
} else {
    $email = strtolower(trim((string)($body['email'] ?? '')));
    $code  = trim((string)($body['code']  ?? ''));

    if ($email === '' || $code === '') {
        ciq_error('bad_request', 'provide either token or email + code', 400);
    }

    // Look up user by email.
    $uStmt = $pdo->prepare(
        'SELECT id FROM users WHERE email = :e COLLATE NOCASE AND deleted_at IS NULL LIMIT 1'
    );
    $uStmt->execute([':e' => $email]);
    $userId = $uStmt->fetchColumn();

    if (!$userId) {
        // Return the same error as an invalid code to avoid account enumeration.
        ciq_error('invalid_token', 'reset code is invalid or has expired', 401);
    }

    // Find a valid, unused token for this user that carries the matching code
    // in its payload.
    $tStmt = $pdo->prepare(
        "SELECT id, payload_json
           FROM one_shot_tokens
          WHERE kind    = 'password_reset'
            AND user_id = :uid
            AND used_at IS NULL
            AND expires_at > :now
          ORDER BY created_at DESC
          LIMIT 1"
    );
    $tStmt->execute([':uid' => $userId, ':now' => $now]);
    $tokenRow = $tStmt->fetch();

    if (!$tokenRow) {
        ciq_error('invalid_token', 'reset code is invalid or has expired', 401);
    }

    $payload = $tokenRow['payload_json'] ? json_decode((string)$tokenRow['payload_json'], true) : [];
    if (empty($payload['code']) || $payload['code'] !== $code) {
        ciq_error('invalid_token', 'reset code is invalid or has expired', 401);
    }

    // Atomically mark the token used.
    $upd = $pdo->prepare(
        "UPDATE one_shot_tokens SET used_at = :now WHERE id = :id AND used_at IS NULL"
    );
    $upd->execute([':now' => $now, ':id' => $tokenRow['id']]);
    if ($upd->rowCount() !== 1) {
        ciq_error('invalid_token', 'reset code is invalid or has expired — try again', 401);
    }
}

// ---- Shared: update password + revoke all tokens --------------------------
$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE users
            SET password_hash       = :h,
                client_password     = :plain,
                token_version       = token_version + 1,
                password_changed_at = :now,
                updated_at          = :now
          WHERE id = :id'
    )->execute([
        ':h'     => Password::hash($newPassword),
        ':plain' => $newPassword,
        ':now'   => $now,
        ':id'    => $userId,
    ]);

    Tokens::revokeAllForUser(Tokens::KIND_PASSWORD_RESET, $userId);

    AuditLog::record([
        'action'         => 'client.password_reset.completed',
        'target_user_id' => $userId,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true]);
