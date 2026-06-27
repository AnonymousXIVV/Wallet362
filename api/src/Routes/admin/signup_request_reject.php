<?php
declare(strict_types=1);

/**
 * POST /api/admin/signup-requests/{id}/reject
 * Body: { reason, code? }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

if (!function_exists('mb_strlen')) {
    function mb_strlen(string $string, ?string $encoding = null): int
    {
        return strlen($string);
    }
}

$requestId = trim((string)($_GET['signup_request_id'] ?? ''));
if ($requestId === '') {
    ciq_error('bad_request', 'signup request id is required', 400);
}

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admins may reject signups', 403);
}

$body   = ciq_json_body();
$reason = trim((string)($body['reason'] ?? ''));
$code   = trim((string)($body['code'] ?? ''));
if ($reason === '') {
    ciq_error('bad_request', 'rejection reason message is required', 400);
}
if (mb_strlen($reason) > 2000) {
    ciq_error('bad_request', 'reason is too long', 400);
}

$pdo = Db::pdo();
$st = $pdo->prepare('SELECT id, status FROM signup_requests WHERE id = :id LIMIT 1');
$st->execute([':id' => $requestId]);
$req = $st->fetch();
if (!$req) {
    ciq_error('not_found', 'signup request not found', 404);
}
if ($req['status'] !== 'pending') {
    ciq_error('conflict', 'signup request is not pending', 409);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$pdo->prepare(
    'UPDATE signup_requests
        SET status = \'rejected\',
            rejection_code = :code,
            rejection_message = :msg,
            reviewed_by = :by,
            reviewed_at = :ts,
            updated_at = :ts
      WHERE id = :id'
)->execute([
    ':code' => $code ?: null,
    ':msg'  => $reason,
    ':by'   => $actor['id'],
    ':ts'   => $now,
    ':id'   => $requestId,
]);

AuditLog::record([
    'action'         => 'admin.signup_reject',
    'actor_admin_id' => $actor['id'],
    'after'          => ['signup_request_id' => $requestId, 'code' => $code],
]);

ciq_json(['ok' => true, 'status' => 'rejected']);
