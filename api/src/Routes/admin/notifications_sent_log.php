<?php
declare(strict_types=1);

/**
 * GET /api/admin/notifications/sent-log
 *
 * Returns the paginated history of notifications sent from the admin panel
 * to client users. Each row represents one "send action" (broadcast or
 * targeted), not one per recipient.
 *
 * Only Super Admins and Office Managers can access this endpoint.
 *
 * Query params:
 *   limit   int   default 50, max 200
 *   offset  int   default 0
 *
 * 200: { log: [...], total: int, limit: int, offset: int, has_more: bool }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$allowedRoles = ['Super Admin', 'Office Manager'];
if (!in_array($actor['role'], $allowedRoles, true)) {
    ciq_error('forbidden', 'Access denied.', 403);
}

$pdo = Db::pdo();

$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 50;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;
if ($limit < 1)   $limit = 1;
if ($limit > 200) $limit = 200;
if ($offset < 0)  $offset = 0;

// Total count
$total = (int)$pdo->query('SELECT COUNT(*) FROM sent_notifications_log')->fetchColumn();

$rows = $pdo->prepare(
    'SELECT id, admin_id, admin_name, kind, message,
            is_broadcast, user_id, user_name, user_email,
            recipient_count, created_at,
            recalled_at, recalled_count
       FROM sent_notifications_log
      ORDER BY created_at DESC, id DESC
      LIMIT :lim OFFSET :off'
);
$rows->bindValue(':lim', $limit,  PDO::PARAM_INT);
$rows->bindValue(':off', $offset, PDO::PARAM_INT);
$rows->execute();
$log = $rows->fetchAll();

ciq_json([
    'log'      => $log,
    'total'    => $total,
    'limit'    => $limit,
    'offset'   => $offset,
    'has_more' => ($offset + count($log)) < $total,
]);
