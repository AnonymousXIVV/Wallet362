<?php
declare(strict_types=1);

/**
 * POST /api/admin/withdrawals/{id}/approve
 *
 * Approves a Pending withdrawal. The held funds remain held — the holding
 * transaction simply flips from Pending to Completed and the withdrawals row
 * goes from Pending to Approved with decided_by/decided_at stamped.
 *
 * Authorization: Super Admin and Office Manager only.
 * Office Manager is restricted to users in their office (silo check).
 *
 * Body (JSON, optional):
 *   note  string  free-form note recorded as decision_note (max 500)
 *
 * 200: { withdrawal: {...} }
 * 403: caller role insufficient
 * 404: withdrawal not found / outside silo
 * 409: withdrawal not Pending
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\AssetDivisors;
use CIQ\Lib\ClientNotify;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

const CIQ_DECISION_NOTE_MAX = 500;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may decide withdrawals', 403);
}

$wid = trim((string)($_GET['withdrawal_id'] ?? ''));
if ($wid === '') {
    ciq_error('bad_request', 'withdrawal id is required', 400);
}

$body = ciq_json_body();
$note = isset($body['note']) ? trim((string)$body['note']) : '';
if ($note !== '' && mb_strlen($note) > CIQ_DECISION_NOTE_MAX) {
    ciq_error('bad_request', 'note exceeds ' . CIQ_DECISION_NOTE_MAX . ' characters', 400);
}
if ($note === '') $note = null;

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

    // Silo: confirm caller can see this client.
    $user = UserAcl::fetchVisibleUser($actor, $w['user_id']);
    if (!$user) {
        $pdo->rollBack();
        ciq_error('not_found', 'withdrawal not found', 404);
    }

    if (!in_array($w['status'], ['Pending', 'Processing'], true)) {
        $pdo->rollBack();
        ciq_error('conflict', 'withdrawal status is ' . $w['status'] . '; only Pending or Processing may be approved', 409);
    }

    $now = gmdate('Y-m-d\TH:i:s\Z');

    if (!empty($w['hold_tx_id'])) {
        $pdo->prepare(
            "UPDATE transactions SET status = 'Completed' WHERE id = :id AND user_id = :uid"
        )->execute([':id' => $w['hold_tx_id'], ':uid' => $w['user_id']]);
    }

    $pdo->prepare(
        "UPDATE withdrawals
            SET status = 'Approved',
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
        'action'         => 'admin.withdrawal_approve',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $w['user_id'],
        'before'         => ['status' => 'Pending'],
        'after'          => [
            'status'        => 'Approved',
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

// Send client notification (outside transaction).
$displayAmt = AssetDivisors::displayAmount((int)$w['amount_minor'], (string)$w['asset']);
$dest = mb_strlen((string)$w['destination']) > 30
    ? mb_substr((string)$w['destination'], 0, 14) . '…' . mb_substr((string)$w['destination'], -10)
    : (string)$w['destination'];

$clientMessage = $note !== null && $note !== ''
    ? $note
    : "✅ Withdrawal Processed — Your withdrawal of {$displayAmt} {$w['asset']} to {$dest} has been successfully processed and sent. If you have any questions, please contact support.";

ClientNotify::emit($w['user_id'], 'transaction', $clientMessage);

// Re-fetch the full updated row for the response (with joined names).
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
