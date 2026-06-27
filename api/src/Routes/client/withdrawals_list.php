<?php
declare(strict_types=1);

/**
 * GET /api/client/withdrawals
 *
 * Returns this user's withdrawal requests (newest first), paginated.
 *
 * Query params:
 *   limit   int   default 50, max 200
 *   offset  int   default 0
 *   status  str   exact match: Pending | Approved | Rejected | Cancelled
 *
 * 200: { withdrawals: [...], total, limit, offset, has_more }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 50;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;
if ($limit < 1)  { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($offset < 0) { ciq_error('bad_request', 'offset must be >= 0', 400); }
if ($limit > 200) { $limit = 200; }

$status = trim((string)($_GET['status'] ?? ''));
$valid  = ['Pending', 'Approved', 'Rejected', 'Cancelled'];
if ($status !== '' && !in_array($status, $valid, true)) {
    ciq_error('bad_request', 'invalid status (' . implode('|', $valid) . ')', 400);
}

$where  = ['user_id = :uid'];
$params = [':uid' => $user['id']];
if ($status !== '') {
    $where[] = 'status = :status';
    $params[':status'] = $status;
}
$whereSql = implode(' AND ', $where);

$count = $pdo->prepare("SELECT COUNT(*) FROM withdrawals WHERE $whereSql");
$count->execute($params);
$total = (int)$count->fetchColumn();

$list = $pdo->prepare(
    "SELECT id, asset, amount_minor, destination, network, note,
            status, hold_tx_id, decision_note, decided_by, decided_at,
            created_at, updated_at
       FROM withdrawals
      WHERE $whereSql
      ORDER BY created_at DESC, id DESC
      LIMIT :limit OFFSET :offset"
);
foreach ($params as $k => $v) {
    $list->bindValue($k, $v);
}
$list->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$list->bindValue(':offset', $offset, PDO::PARAM_INT);
$list->execute();
$rows = $list->fetchAll();

foreach ($rows as &$r) {
    $r['amount_minor'] = (int)$r['amount_minor'];
}
unset($r);

ciq_json([
    'withdrawals' => $rows,
    'total'       => $total,
    'limit'       => $limit,
    'offset'      => $offset,
    'has_more'    => ($offset + count($rows)) < $total,
]);
