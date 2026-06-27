<?php
declare(strict_types=1);

/**
 * GET /api/admin/password-reset-requests
 *
 * Lists pending password reset requests: client submitted a reset request
 * but admin has not yet sent a code.
 *
 * 200: { items: [{id, user_id, user_name, user_email, requested_at}] }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'Super Admin only', 403);
}

$pdo = Db::pdo();

$rows = $pdo->query(
    "SELECT al.id,
            al.target_user_id AS user_id,
            u.name            AS user_name,
            u.email           AS user_email,
            al.created_at     AS requested_at
       FROM audit_log al
       JOIN users u ON u.id = al.target_user_id
      WHERE al.action = 'client.password_reset.requested'
        AND u.deleted_at IS NULL
        AND NOT EXISTS (
            SELECT 1 FROM audit_log al2
             WHERE al2.target_user_id = al.target_user_id
               AND al2.action = 'admin.password_reset.code_sent'
               AND al2.created_at >= al.created_at
        )
      ORDER BY al.created_at DESC"
)->fetchAll();

ciq_json(['items' => array_values($rows ?: [])]);
