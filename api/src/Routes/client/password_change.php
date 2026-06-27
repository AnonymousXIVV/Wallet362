<?php
declare(strict_types=1);

/**
 * POST /api/client/password
 *
 * Body:
 *   current_password   string  required
 *   new_password       string  required, >= 8 chars
 *
 * Verifies the current password, hashes and stores the new one, and bumps
 * users.token_version so every other outstanding session is invalidated on
 * its next request. The token used for THIS request stays valid because the
 * AuthGuard already verified its `tv` claim against the *old* version BEFORE
 * we bump — but since we re-issue a fresh token below and return it, the
 * client can swap its stored bearer over and continue working without
 * a sign-out / sign-in dance.
 *
 * 200: { ok: true, token, expires_in }
 * 400: missing/short fields, or new == current
 * 401: current password mismatch
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Jwt;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

const CIQ_PASSWORD_CHANGE_MIN = 8;
const CIQ_PASSWORD_TTL = 24 * 3600;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

$current = (string)($body['current_password'] ?? '');
$next    = (string)($body['new_password']     ?? '');

if ($current === '' || $next === '') {
    ciq_error('bad_request', 'current_password and new_password are required', 400);
}
if (mb_strlen($next) < CIQ_PASSWORD_CHANGE_MIN) {
    ciq_error('bad_request', 'new_password must be at least ' . CIQ_PASSWORD_CHANGE_MIN . ' characters', 400);
}
if (hash_equals($current, $next)) {
    ciq_error('bad_request', 'new_password must differ from current_password', 400);
}

$pdo = Db::pdo();

// Re-fetch credential columns + tv (AuthGuard strips token_version for safety).
// We check client_password first so admin-created accounts (which may have
// a plain-text client_password but no bcrypt hash) can also change their password.
$stmt = $pdo->prepare('SELECT password_hash, client_password, token_version FROM users WHERE id = :id LIMIT 1');
$stmt->execute([':id' => $user['id']]);
$row = $stmt->fetch();
if (!$row) {
    ciq_error('unauthorized', 'account not found', 401);
}

$plainPwd = (string)($row['client_password'] ?? '');
$hashPwd  = (string)($row['password_hash']   ?? '');

if ($plainPwd === '' && $hashPwd === '') {
    ciq_error('wrong_password', 'No password is set on this account. Please contact support.', 422);
}

$passwordOk = false;
if ($plainPwd !== '') {
    $passwordOk = ($current === $plainPwd);
}
if (!$passwordOk && $hashPwd !== '') {
    $passwordOk = Password::verify($current, $hashPwd);
}
if (!$passwordOk) {
    ciq_error('wrong_password', 'The current password you entered is incorrect.', 422);
}

$newHash = Password::hash($next);
$now     = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Bump tv atomically so every outstanding bearer is revoked on next call.
    // SQLite's RETURNING + open transaction is finicky (the cursor must be
    // fully drained before commit) so we do a plain UPDATE and a follow-up
    // SELECT — both inside the same transaction.
    $pdo->prepare(
        'UPDATE users
            SET password_hash       = :hash,
                client_password     = :plainpwd,
                token_version       = token_version + 1,
                password_changed_at = :now,
                updated_at          = :now
          WHERE id = :id'
    )->execute([':hash' => $newHash, ':plainpwd' => $next, ':now' => $now, ':id' => $user['id']]);

    $tvStmt = $pdo->prepare('SELECT token_version FROM users WHERE id = :id');
    $tvStmt->execute([':id' => $user['id']]);
    $newTv = (int)$tvStmt->fetchColumn();

    AuditLog::record([
        'action'         => 'client.password_change',
        'target_user_id' => $user['id'],
        'after'          => ['token_version' => $newTv],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

// Issue a fresh bearer carrying the new tv so the active session keeps working.
$token = Jwt::sign(
    ['sub' => $user['id'], 'name' => $user['name'], 'email' => $user['email'], 'tv' => $newTv],
    Jwt::AUD_CLIENT,
    CIQ_PASSWORD_TTL
);

ciq_json([
    'ok'         => true,
    'token'      => $token,
    'token_type' => 'Bearer',
    'expires_in' => CIQ_PASSWORD_TTL,
]);
