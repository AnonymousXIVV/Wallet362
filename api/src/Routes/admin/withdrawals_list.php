<?php
declare(strict_types=1);

/**
 * GET /api/admin/withdrawals
 *
 * Returns withdrawal requests scoped to the caller's silo.
 *   Super Admin    — all
 *   Office Manager — users whose agent is in caller's office
 *   Team Leader    — users whose agent is in caller's team
 *   Agent          — users assigned to caller
 *
 * Query params:
 *   limit   int   default 50, max 200
 *   offset  int   default 0
 *   status  str   Pending | Approved | Rejected | Cancelled
 *   asset   str   USD | BTC | ETH | USDT
 *
 * 200: {
 *   withdrawals: [
 *     {
 *       id, user_id, user_name, user_email,
 *       asset, amount_minor, destination, network, note,
 *       status, hold_tx_id, decision_note, decided_by, decided_by_name, decided_at,
 *       created_at, updated_at
 *     }, ...
 *   ],
 *   total, limit, offset, has_more
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor    = AuthGuard::requireAdmin();
$role     = $actor['role'];
$adminId  = $actor['id'];
$officeId = $actor['office_id'] ?? null;
$teamId   = $actor['team_id']   ?? null;

if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager has no office assigned', 403);
}
if ($role === 'Team Leader' && $teamId === null) {
    ciq_error('forbidden', 'Team Leader has no team assigned', 403);
}

$pdo = Db::pdo();

$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 50;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;
if ($limit < 1)   { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($offset < 0)  { ciq_error('bad_request', 'offset must be >= 0', 400); }
if ($limit > 200) { $limit = 200; }

$status = trim((string)($_GET['status']  ?? ''));
$asset  = trim((string)($_GET['asset']   ?? ''));
$userId = trim((string)($_GET['user_id'] ?? ''));
$validS = ['Pending', 'Processing', 'Approved', 'Rejected', 'Cancelled'];
$validA = ['USD', 'BTC', 'ETH', 'USDT', 'CARD'];
// Support comma-separated statuses (e.g. "Pending,Processing" for the queue tab).
$statusList = [];
if ($status !== '') {
    foreach (explode(',', $status) as $s) {
        $s = trim($s);
        if (!in_array($s, $validS, true)) { ciq_error('bad_request', 'invalid status: ' . $s, 400); }
        $statusList[] = $s;
    }
}
if ($asset  !== '' && !in_array($asset,  $validA, true)) { ciq_error('bad_request', 'invalid asset',  400); }

$where  = [];
$params = [];
switch ($role) {
    case 'Super Admin':
        break;
    case 'Office Manager':
        $where[] = 'u.agent_id IN (SELECT id FROM admins WHERE office_id = :silo_office)';
        $params[':silo_office'] = $officeId;
        break;
    case 'Team Leader':
        $where[] = 'u.agent_id IN (SELECT id FROM admins WHERE team_id = :silo_team)';
        $params[':silo_team'] = $teamId;
        break;
    case 'Agent':
        $where[] = 'u.agent_id = :silo_agent';
        $params[':silo_agent'] = $adminId;
        break;
    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}
if (count($statusList) === 1) {
    $where[] = 'w.status = :status';
    $params[':status'] = $statusList[0];
} elseif (count($statusList) > 1) {
    $placeholders = implode(',', array_map(fn($i) => ':status' . $i, array_keys($statusList)));
    $where[] = "w.status IN ($placeholders)";
    foreach ($statusList as $i => $sv) { $params[':status' . $i] = $sv; }
}
if ($asset  !== '') { $where[] = 'w.asset   = :asset';   $params[':asset']   = $asset; }
if ($userId !== '') { $where[] = 'w.user_id = :user_id'; $params[':user_id'] = $userId; }
$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$from = "FROM withdrawals w
         JOIN users  u ON u.id = w.user_id
    LEFT JOIN admins d ON d.id = w.decided_by";

$count = $pdo->prepare("SELECT COUNT(*) $from $whereSql");
$count->execute($params);
$total = (int)$count->fetchColumn();

$list = $pdo->prepare("
    SELECT
        w.id, w.user_id, u.name AS user_name, u.email AS user_email,
        w.asset, w.amount_minor, w.destination, w.network, w.note,
        w.status, w.hold_tx_id, w.decision_note,
        w.decided_by, d.name AS decided_by_name, w.decided_at,
        w.created_at, w.updated_at
    $from
    $whereSql
    ORDER BY w.created_at DESC, w.id DESC
    LIMIT :limit OFFSET :offset
");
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
    'withdrawals' => $rows,
    'total'       => $total,
    'limit'       => $limit,
    'offset'      => $offset,
    'has_more'    => ($offset + count($rows)) < $total,
]);
