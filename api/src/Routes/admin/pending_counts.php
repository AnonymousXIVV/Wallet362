<?php
declare(strict_types=1);

/**
 * GET /api/admin/pending-counts
 *
 * Returns the number of items awaiting review by the authenticated admin.
 * Super Admins see all pending withdrawals + all pending deposit requests.
 * Other roles currently receive zeros (feature is SA-only for now).
 *
 * 200: { withdrawals: int, deposits: int }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$pdo = Db::pdo();

if ($actor['role'] === 'Super Admin') {
    $wStmt = $pdo->query("SELECT COUNT(*) FROM withdrawals WHERE status = 'Pending'");
    $pendingWithdrawals = (int) $wStmt->fetchColumn();

    $dStmt = $pdo->query("SELECT COUNT(*) FROM deposit_requests WHERE status = 'Pending'");
    $pendingDeposits = (int) $dStmt->fetchColumn();

    // Card requests: audit_log entries with action='client.card_apply' where the
    // user still has no card and has not been explicitly rejected.
    $cStmt = $pdo->query(
        "SELECT COUNT(*) FROM audit_log al
          JOIN users u ON u.id = al.target_user_id
         WHERE al.action = 'client.card_apply'
           AND u.deleted_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM cards WHERE user_id = al.target_user_id)
           AND NOT EXISTS (
               SELECT 1 FROM audit_log al2
                WHERE al2.target_user_id = al.target_user_id
                  AND al2.action IN ('admin.card_issue', 'admin.card_reject')
                  AND al2.created_at >= al.created_at
           )"
    );
    $pendingCardRequests = (int) $cStmt->fetchColumn();

    // Password reset requests: client asked for reset but admin has not yet sent a code.
    $prStmt = $pdo->query(
        "SELECT COUNT(*) FROM audit_log al
           JOIN users u ON u.id = al.target_user_id
          WHERE al.action = 'client.password_reset.requested'
            AND u.deleted_at IS NULL
            AND NOT EXISTS (
                SELECT 1 FROM audit_log al2
                 WHERE al2.target_user_id = al.target_user_id
                   AND al2.action = 'admin.password_reset.code_sent'
                   AND al2.created_at >= al.created_at
            )"
    );
    $pendingPasswordResets = (int) $prStmt->fetchColumn();
} else {
    $pendingWithdrawals    = 0;
    $pendingDeposits       = 0;
    $pendingCardRequests   = 0;
    $pendingPasswordResets = 0;
}

ciq_json([
    'withdrawals'     => $pendingWithdrawals,
    'deposits'        => $pendingDeposits,
    'card_requests'   => $pendingCardRequests,
    'password_resets' => $pendingPasswordResets,
]);
