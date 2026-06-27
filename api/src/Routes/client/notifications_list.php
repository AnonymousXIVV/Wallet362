<?php
declare(strict_types=1);

/**
 * GET /api/client/notifications
 *
 * Returns this user's notifications, newest first, with cursor pagination
 * keyed on `created_at`. The unread number is computed in SQL so it stays
 * correct as the caller pages through.
 *
 * Query params:
 *   limit         int  default 50, max 200
 *   before        str  ISO ts; created_at < before  (cursor pagination)
 *   only_unread   bool 1 = only unread
 *
 * 200: { notifications: [...], unread_count, has_more, next_before }
 */

use CIQ\Db;
use CIQ\Lib\PriceAlerts;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

$prefsRow = $pdo->prepare('SELECT value FROM user_preferences WHERE user_id = :uid LIMIT 1');
$prefsRow->execute([':uid' => $user['id']]);
$prefsRaw = $prefsRow->fetchColumn();
if ($prefsRaw) {
    $prefs = json_decode((string)$prefsRaw, true);
    if (is_array($prefs)) {
        try {
            PriceAlerts::evaluateForUser($user['id'], $prefs);
        } catch (\Throwable $e) {
            // Ignore — list still returns.
        }
    }
}

$limit  = isset($_GET['limit']) ? (int)$_GET['limit'] : 50;
if ($limit < 1)   ciq_error('bad_request', 'limit must be >= 1', 400);
if ($limit > 200) $limit = 200;

$before     = trim((string)($_GET['before']      ?? ''));
$onlyUnread = (string)($_GET['only_unread'] ?? '') === '1';

$where  = ['user_id = :uid'];
$params = [':uid' => $user['id']];
if ($before !== '')  { $where[] = 'created_at < :before'; $params[':before'] = $before; }
if ($onlyUnread)     { $where[] = 'read_at IS NULL'; }

$whereSql = implode(' AND ', $where);

$listStmt = $pdo->prepare(
    "SELECT id, kind, message, read_at, created_at
       FROM notifications
      WHERE $whereSql
      ORDER BY created_at DESC, id DESC
      LIMIT :limit"
);
foreach ($params as $k => $v) $listStmt->bindValue($k, $v);
$listStmt->bindValue(':limit', $limit, PDO::PARAM_INT);
$listStmt->execute();
$rows = $listStmt->fetchAll();

$hasMore = false;
$nextBefore = null;
if (count($rows) === $limit && $rows) {
    $oldest = $rows[count($rows) - 1]['created_at'];
    $peek = $pdo->prepare(
        "SELECT 1 FROM notifications
          WHERE user_id = :uid AND created_at < :ts LIMIT 1"
    );
    $peek->execute([':uid' => $user['id'], ':ts' => $oldest]);
    if ((bool)$peek->fetchColumn()) {
        $hasMore = true;
        $nextBefore = $oldest;
    }
}

$countStmt = $pdo->prepare(
    'SELECT COUNT(*) FROM notifications
      WHERE user_id = :uid AND read_at IS NULL'
);
$countStmt->execute([':uid' => $user['id']]);
$unread = (int)$countStmt->fetchColumn();

ciq_json([
    'notifications' => $rows,
    'unread_count'  => $unread,
    'has_more'      => $hasMore,
    'next_before'   => $nextBefore,
]);
