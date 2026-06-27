<?php
declare(strict_types=1);

/**
 * POST /api/admin/card-requests/{audit_id}/reject
 *
 * Rejects a pending card application. Logs the decision in audit_log
 * and sends the client an in-app notification with the rejection reason.
 *
 * Body (JSON):
 *   reason  string  required  Rejection reason / message sent to client
 *   code    string  optional  Short rejection code (e.g. KYC_REQUIRED)
 *
 * Super Admin only.
 *
 * 200: { ok: true }
 * 400: missing reason
 * 403: not Super Admin
 * 404: audit entry not found
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;
use CIQ\Ulid;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may reject card requests', 403);
}

$auditId = trim((string)($_GET['audit_id'] ?? ''));
if ($auditId === '') {
    ciq_error('bad_request', 'audit_id is required', 400);
}

$pdo = Db::pdo();

$appStmt = $pdo->prepare(
    "SELECT al.id, al.target_user_id, al.after_json,
            u.name
       FROM audit_log al
       JOIN users u ON u.id = al.target_user_id
      WHERE al.id = :id
        AND al.action = 'client.card_apply'
        AND u.deleted_at IS NULL
      LIMIT 1"
);
$appStmt->execute([':id' => $auditId]);
$app = $appStmt->fetch();

if (!$app) {
    ciq_error('not_found', 'card application not found', 404);
}

$body   = ciq_json_body();
$reason = trim((string)($body['reason'] ?? ''));
$code   = trim((string)($body['code']   ?? ''));

if ($reason === '') {
    ciq_error('bad_request', 'reason is required', 400);
}

$userId = $app['target_user_id'];
$after  = $app['after_json'] ? json_decode((string)$app['after_json'], true) : [];
$now    = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    AuditLog::record([
        'action'         => 'admin.card_reject',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'after'          => [
            'from_request_id' => $auditId,
            'requested_type'  => $after['requested_type'] ?? null,
            'reason'          => $reason,
            'code'            => $code !== '' ? $code : null,
            'user_name'       => $app['name'],
        ],
    ]);

    $pdo->prepare(
        "INSERT INTO notifications (id, user_id, kind, message, read_at, created_at)
         VALUES (:nid, :uid, 'system', :msg, NULL, :now)"
    )->execute([
        ':nid' => Ulid::generate(),
        ':uid' => $userId,
        ':msg' => $reason,
        ':now' => $now,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true]);
