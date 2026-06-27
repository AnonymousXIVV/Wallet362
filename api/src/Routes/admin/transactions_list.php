<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/transactions
 *
 * Paginated, filtered ledger view of one client — same shape as the client's
 * own /api/client/transactions but scoped by an admin and gated by silo.
 *
 * Query params (all optional):
 *   limit   int  default 50, max 200
 *   offset  int  default 0
 *   type    str  exact match
 *   asset   str  exact match
 *   status  str  exact match (Pending|Completed|Reversed)
 *   from    str  ISO timestamp; created_at >= from
 *   to      str  ISO timestamp; created_at <  to
 *
 * 200: { transactions: [...], total, limit, offset, has_more }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$pdo = Db::pdo();

$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 50;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;
if ($limit < 1)   ciq_error('bad_request', 'limit must be >= 1', 400);
if ($limit > 200) $limit = 200;
if ($offset < 0)  ciq_error('bad_request', 'offset must be >= 0', 400);

$type   = trim((string)($_GET['type']   ?? ''));
$asset  = trim((string)($_GET['asset']  ?? ''));
$status = trim((string)($_GET['status'] ?? ''));
$from   = trim((string)($_GET['from']   ?? ''));
$to     = trim((string)($_GET['to']     ?? ''));

$where  = ['user_id = :uid'];
$params = [':uid' => $userId];
if ($type   !== '') { $where[] = 'type = :type';     $params[':type']   = $type; }
if ($asset  !== '') { $where[] = 'asset = :asset';   $params[':asset']  = $asset; }
if ($status !== '') { $where[] = 'status = :status'; $params[':status'] = $status; }
if ($from   !== '') { $where[] = 'created_at >= :from'; $params[':from'] = $from; }
if ($to     !== '') { $where[] = 'created_at <  :to';   $params[':to']   = $to; }

$whereSql = implode(' AND ', $where);

$count = $pdo->prepare("SELECT COUNT(*) FROM transactions WHERE $whereSql");
$count->execute($params);
$total = (int)$count->fetchColumn();

$list = $pdo->prepare(
    "SELECT id, type, asset, amount_minor, description, status, created_by, created_at
       FROM transactions
      WHERE $whereSql
      ORDER BY created_at DESC, id DESC
      LIMIT :limit OFFSET :offset"
);
foreach ($params as $k => $v) { $list->bindValue($k, $v); }
$list->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$list->bindValue(':offset', $offset, PDO::PARAM_INT);
$list->execute();
$rows = $list->fetchAll();
foreach ($rows as &$r) {
    $r['amount_minor'] = (int)$r['amount_minor'];
}
unset($r);

ciq_json([
    'user'         => ['id' => $user['id'], 'name' => $user['name'], 'email' => $user['email']],
    'transactions' => $rows,
    'total'        => $total,
    'limit'        => $limit,
    'offset'       => $offset,
    'has_more'     => ($offset + count($rows)) < $total,
]);
