<?php
declare(strict_types=1);

/**
 * POST /api/admin/deposit-requests/{id}/reject
 *
 * Super Admin rejects a Pending deposit request.
 * No balance change is made (funds were never credited).
 * A client notification is sent with the reason.
 *
 * Body (JSON):
 *   reason  string  optional  human-readable reason shown to client
 *   code    string  optional  machine code e.g. "DUPLICATE_DETECTED"
 *
 * 200: { ok: true }
 * 403: non-SA caller
 * 404: request not found
 * 409: request not Pending
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\ClientNotify;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admins may reject deposit requests', 403);
}

$reqId = trim((string)($_GET['deposit_request_id'] ?? ''));
if ($reqId === '') {
    ciq_error('bad_request', 'deposit_request_id is required', 400);
}

$body   = ciq_json_body();
$reason = trim((string)($body['reason'] ?? ''));
$code   = trim((string)($body['code']   ?? ''));

$pdo = Db::pdo();

$drStmt = $pdo->prepare('SELECT * FROM deposit_requests WHERE id = :id LIMIT 1');
$drStmt->execute([':id' => $reqId]);
$dr = $drStmt->fetch();

if (!$dr) ciq_error('not_found', 'deposit request not found', 404);
if ($dr['status'] !== 'Pending') {
    ciq_error('conflict', 'deposit request is already ' . $dr['status'], 409);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->prepare(
    "UPDATE deposit_requests
        SET status           = 'Rejected',
            rejection_reason = :reason,
            rejection_code   = :code,
            decided_by       = :admin,
            decided_at       = :now,
            updated_at       = :now
      WHERE id = :id"
)->execute([
    ':reason' => $reason ?: null,
    ':code'   => $code   ?: null,
    ':admin'  => $actor['id'],
    ':now'    => $now,
    ':id'     => $reqId,
]);

AuditLog::record([
    'action'         => 'admin.deposit_request_reject',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'target_user_id' => $dr['user_id'],
    'before'         => ['status' => 'Pending'],
    'after'          => ['status' => 'Rejected', 'reason' => $reason, 'code' => $code],
]);

$fmtAmt = rtrim(rtrim(number_format((float)$dr['amount_display'], 8, '.', ''), '0'), '.');
$msg    = "❌ Deposit Update — Your deposit of {$fmtAmt} {$dr['asset']} could not be processed.";
if ($reason !== '') {
    $msg .= " {$reason}";
} else {
    $msg .= " If you believe this is an error, please contact our support team.";
}
$msg .= " Reference: {$reqId}";

ClientNotify::emit($dr['user_id'], 'transaction', $msg);

ciq_json(['ok' => true]);
