<?php
declare(strict_types=1);

/**
 * POST /api/admin/password-reset-requests/{user_id}/send-code
 *
 * Body: { code: "123456" }
 *
 * Admin supplies a 6-digit code. We store it in a one-shot token so the
 * client can complete the reset via the existing password_reset.php path
 * (email + code + new_password). We email the code to the client and
 * record an audit entry so this request disappears from the queue.
 *
 * 200: { ok: true }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\Mailer;
use CIQ\Lib\Tokens;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = (string)($_GET['user_id'] ?? '');
if ($userId === '') ciq_error('bad_request', 'user_id is required', 400);

$body = ciq_json_body();
$code = trim((string)($body['code'] ?? ''));
if (!preg_match('/^\d{6}$/', $code)) {
    ciq_error('bad_request', 'code must be exactly 6 digits', 400);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, name, email FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1'
);
$stmt->execute([':id' => $userId]);
$user = $stmt->fetch();
if (!$user) ciq_error('not_found', 'user not found', 404);

$settingsRow = $pdo->query("SELECT value FROM platform_settings WHERE key = 'main' LIMIT 1")->fetch();
$platformSettings = $settingsRow ? (json_decode($settingsRow['value'], true) ?: []) : [];
$platformName = trim((string)($platformSettings['platformName'] ?? '')) ?: 'Chain-IQ';

$ttl = 3600; // 1 hour
[$publicToken, ] = Tokens::issue(Tokens::KIND_PASSWORD_RESET, $ttl, [
    'user_id' => $userId,
    'payload' => ['code' => $code],
]);

Mailer::deliver(
    $user['email'],
    "Your {$platformName} Password Reset Code",
    implode("\n\n", [
        "Dear {$user['name']},",
        "Your password reset code is: {$code}",
        "This code expires in 1 hour. Please visit the {$platformName} platform and enter this code when prompted.",
        "If you did not request a password reset, please ignore this email or contact our support team.",
        "Best regards,\n{$platformName} Support Team",
    ]),
    ['kind' => 'password_reset', 'user_id' => $userId]
);

AuditLog::record([
    'action'         => 'admin.password_reset.code_sent',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $userId,
    'after'          => ['code_dispatched' => true],
]);

ciq_json(['ok' => true]);
