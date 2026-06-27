<?php
declare(strict_types=1);

/**
 * POST /api/client/email
 *
 * Body:
 *   current_password  string  required
 *   new_email         string  required, must be a valid email and not in use
 *
 * The current password is required as confirmation (otherwise an attacker
 * with a stolen but still-valid bearer could lock the user out of their
 * own account by swapping the email). Email change does NOT bump
 * token_version — the same `sub` still resolves to the same user.
 *
 * 200: { user: { id, name, email, updated_at } }
 * 400: missing fields, malformed email, or new == current
 * 401: current_password is wrong
 * 409: new_email is already in use by someone else
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Password;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

$current  = (string)($body['current_password'] ?? '');
$newEmail = strtolower(trim((string)($body['new_email'] ?? '')));

if ($current === '' || $newEmail === '') {
    ciq_error('bad_request', 'current_password and new_email are required', 400);
}
if (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
    ciq_error('bad_request', 'new_email is not a valid address', 400);
}
if (strcasecmp($newEmail, $user['email']) === 0) {
    ciq_error('bad_request', 'new_email must differ from current email', 400);
}

$pdo = Db::pdo();

// Fetch both credential columns so admin-created accounts (which have a
// plain-text client_password but no bcrypt hash) can also change their email.
$pwStmt = $pdo->prepare('SELECT password_hash, client_password FROM users WHERE id = :id LIMIT 1');
$pwStmt->execute([':id' => $user['id']]);
$pwRow = $pwStmt->fetch();
$plainPwd = (string)($pwRow['client_password'] ?? '');
$hashPwd  = (string)($pwRow['password_hash']   ?? '');

$passwordOk = false;
if ($plainPwd !== '') {
    $passwordOk = ($current === $plainPwd);
}
if (!$passwordOk && $hashPwd !== '') {
    $passwordOk = Password::verify($current, $hashPwd);
}
if (!$passwordOk) {
    ciq_error('unauthorized', 'current_password is incorrect', 401);
}

// Uniqueness — don't trust the index alone; surface a clean 409.
$dupe = $pdo->prepare('SELECT 1 FROM users WHERE email = :email COLLATE NOCASE AND id != :id LIMIT 1');
$dupe->execute([':email' => $newEmail, ':id' => $user['id']]);
if ($dupe->fetchColumn()) {
    ciq_error('email_taken', 'that email is already in use', 409);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE users SET email = :email, updated_at = :now WHERE id = :id'
    )->execute([':email' => $newEmail, ':now' => $now, ':id' => $user['id']]);

    AuditLog::record([
        'action'         => 'client.email_change',
        'target_user_id' => $user['id'],
        'before'         => ['email' => $user['email']],
        'after'          => ['email' => $newEmail],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    if (str_contains($e->getMessage(), 'UNIQUE constraint failed: users.email')) {
        ciq_error('email_taken', 'that email is already in use', 409);
    }
    throw $e;
}

ciq_json([
    'user' => [
        'id'         => $user['id'],
        'name'       => $user['name'],
        'email'      => $newEmail,
        'updated_at' => $now,
    ],
]);
