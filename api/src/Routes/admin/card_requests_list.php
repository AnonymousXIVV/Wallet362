<?php
declare(strict_types=1);

/**
 * GET /api/admin/card-requests
 *
 * Lists pending card applications submitted by clients via
 * POST /api/client/cards/apply. A request is "pending" when an
 * audit_log row with action='client.card_apply' exists for a user
 * who does not yet have a card and has not been explicitly rejected.
 *
 * Super Admin only.
 *
 * 200: { items: [...], total: int }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may view card requests', 403);
}

$pdo = Db::pdo();

$rows = $pdo->query(
    "SELECT
         al.id,
         al.target_user_id  AS user_id,
         al.after_json,
         al.created_at,
         u.name             AS user_name,
         u.email            AS user_email,
         u.kyc_status
     FROM audit_log al
     JOIN users u ON u.id = al.target_user_id
     WHERE al.action = 'client.card_apply'
       AND u.deleted_at IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM cards WHERE user_id = al.target_user_id
       )
       AND NOT EXISTS (
           SELECT 1 FROM audit_log al2
            WHERE al2.target_user_id = al.target_user_id
              AND al2.action IN ('admin.card_issue', 'admin.card_reject')
              AND al2.created_at >= al.created_at
       )
     ORDER BY al.created_at ASC"
)->fetchAll();

$items = [];
foreach ($rows as $r) {
    $after = $r['after_json'] ? json_decode((string)$r['after_json'], true) : [];
    $items[] = [
        'id'             => $r['id'],
        'user_id'        => $r['user_id'],
        'user_name'      => $r['user_name'],
        'user_email'     => $r['user_email'],
        'kyc_status'     => $r['kyc_status'],
        'requested_type' => $after['requested_type'] ?? 'Platinum',
        'note'           => $after['note'] ?? null,
        'created_at'     => $r['created_at'],
    ];
}

ciq_json(['items' => $items, 'total' => count($items)]);
