<?php
declare(strict_types=1);

/**
 * POST /api/admin/withdrawals/{id}/hold
 *
 * Moves a Pending withdrawal to Processing status.
 * - Balance is NOT changed (funds remain held).
 * - The holding transaction stays Pending (client sees it as pending).
 * - A custom notification is sent to the client.
 * - The withdrawal can later be Approved or Rejected.
 *
 * Authorization: Super Admin and Office Manager only.
 *
 * Body (JSON):
 *   note  string  required (1..500) — message sent to the client
 *
 * 200: { withdrawal: {...} }
 * 400: missing note
 * 409: withdrawal is not Pending
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\AssetDivisors;
use CIQ\Lib\ClientNotify;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may decide withdrawals', 403);
}

$wid = trim((string)($_GET['withdrawal_id'] ?? ''));
if ($wid === '') {
    ciq_error('bad_request', 'withdrawal id is required', 400);
}

$body = ciq_json_body();
$note = trim((string)($body['note'] ?? ''));
if ($note === '') {
    ciq_error('bad_request', 'note is required (a message will be sent to the client)', 400);
}
if (mb_strlen($note) > 500) {
    ciq_error('bad_request', 'note exceeds 500 characters', 400);
}

$pdo = Db::pdo();
$pdo->beginTransaction();
try {
    $wStmt = $pdo->prepare(
        'SELECT id, user_id, asset, amount_minor, destination, status, hold_tx_id
           FROM withdrawals WHERE id = :id LIMIT 1'
    );
    $wStmt->execute([':id' => $wid]);
    $w = $wStmt->fetch();
    if (!$w) {
        $pdo->rollBack();
        ciq_error('not_found', 'withdrawal not found', 404);
    }

    $user = UserAcl::fetchVisibleUser($actor, $w['user_id']);
    if (!$user) {
        $pdo->rollBack();
        ciq_error('not_found', 'withdrawal not found', 404);
    }

    if ($w['status'] !== 'Pending') {
        $pdo->rollBack();
        ciq_error('conflict', 'withdrawal status is ' . $w['status'] . '; only Pending may be placed on hold', 409);
    }

    $now = gmdate('Y-m-d\TH:i:s\Z');

    $pdo->prepare(
        "UPDATE withdrawals
            SET status        = 'Processing',
                decision_note = :note,
                decided_by    = :admin,
                decided_at    = :now,
                updated_at    = :now
          WHERE id = :id"
    )->execute([
        ':note'  => $note,
        ':admin' => $actor['id'],
        ':now'   => $now,
        ':id'    => $wid,
    ]);

    AuditLog::record([
        'action'         => 'admin.withdrawal_hold',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $w['user_id'],
        'before'         => ['status' => 'Pending'],
        'after'          => [
            'status'        => 'Processing',
            'withdrawal_id' => $wid,
            'asset'         => $w['asset'],
            'amount_minor'  => (int)$w['amount_minor'],
            'note'          => $note,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}

// Send notification outside the transaction.
ClientNotify::emit($w['user_id'], 'transaction', $note);

$row = $pdo->prepare(
    "SELECT w.*, u.name AS user_name, u.email AS user_email, d.name AS decided_by_name
       FROM withdrawals w
       JOIN users  u ON u.id = w.user_id
       LEFT JOIN admins d ON d.id = w.decided_by
      WHERE w.id = :id"
);
$row->execute([':id' => $wid]);
$updated = $row->fetch();
$updated['amount_minor'] = (int)$updated['amount_minor'];

ciq_json(['withdrawal' => $updated]);
