<?php
declare(strict_types=1);

/**
 * GET /api/admin/notifications
 *
 * Per-admin event feed (withdrawal requests, KYC submissions, card
 * applications, new client messages, etc.) Each row is private to one
 * admin so unread counts are exact.
 *
 * Query params:
 *   limit         int  default 50, max 200
 *   before        str  ISO ts; created_at < before  (cursor pagination)
 *   only_unread   bool 1 = only unread
 *   kind          str  exact slug filter
 *
 * 200: { notifications: [...], unread_count, has_more }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$limit  = isset($_GET['limit']) ? (int)$_GET['limit'] : 50;
if ($limit < 1)   ciq_error('bad_request', 'limit must be >= 1', 400);
if ($limit > 200) $limit = 200;

$before     = trim((string)($_GET['before']      ?? ''));
$onlyUnread = (string)($_GET['only_unread'] ?? '') === '1';
$kind       = trim((string)($_GET['kind']        ?? ''));

$where  = ['admin_id = :aid'];
$params = [':aid' => $actor['id']];
if ($before     !== '') { $where[] = 'created_at < :before'; $params[':before'] = $before; }
if ($onlyUnread)        { $where[] = 'read_at IS NULL'; }
if ($kind       !== '') { $where[] = 'kind = :kind'; $params[':kind'] = $kind; }

$whereSql = implode(' AND ', $where);

$list = $pdo->prepare(
    "SELECT id, kind, title, body, link_user_id, link_kind, link_id, read_at, created_at
       FROM admin_notifications
      WHERE $whereSql
      ORDER BY created_at DESC, id DESC
      LIMIT :limit"
);
foreach ($params as $k => $v) $list->bindValue($k, $v);
$list->bindValue(':limit', $limit, PDO::PARAM_INT);
$list->execute();
$rows = $list->fetchAll();

// has_more peek
$hasMore = false;
if (count($rows) === $limit && $rows) {
    $oldest = $rows[count($rows) - 1]['created_at'];
    $peek = $pdo->prepare(
        "SELECT 1 FROM admin_notifications
          WHERE admin_id = :aid AND created_at < :ts LIMIT 1"
    );
    $peek->execute([':aid' => $actor['id'], ':ts' => $oldest]);
    $hasMore = (bool)$peek->fetchColumn();
}

$unreadStmt = $pdo->prepare(
    'SELECT COUNT(*) FROM admin_notifications
      WHERE admin_id = :aid AND read_at IS NULL'
);
$unreadStmt->execute([':aid' => $actor['id']]);
$unread = (int)$unreadStmt->fetchColumn();

ciq_json([
    'notifications' => $rows,
    'unread_count'  => $unread,
    'limit'         => $limit,
    'has_more'      => $hasMore,
]);
