<?php
declare(strict_types=1);

/**
 * GET /api/admin/transactions
 *
 * Silo-scoped global ledger view across every client the calling admin can
 * see. Used by the SuperAdminPanel "Transactions" tab as the single source
 * of truth, replacing the legacy localStorage cache (`chainiq_transactions_global`).
 *
 * Visibility (mirrors users_list.php and UserAcl):
 *   Super Admin    — every transaction
 *   Office Manager — transactions belonging to users whose assigned agent is
 *                    in this OM's office
 *   Team Leader    — transactions belonging to users whose assigned agent is
 *                    in this TL's team
 *   Agent          — only transactions of users directly assigned to this agent
 *
 * Query params (all optional):
 *   limit   int  default 100, max 500
 *   offset  int  default 0
 *   type    str  exact match on transactions.type
 *   asset   str  exact match on transactions.asset (uppercase)
 *   status  str  exact match: Pending | Completed | Failed | Reversed
 *   search  str  partial, case-insensitive match on user name/email or tx id
 *   from    str  ISO timestamp; created_at >= from
 *   to      str  ISO timestamp; created_at <  to
 *
 * 200: {
 *   transactions: [
 *     { id, user_id, user_name, user_email, type, asset, amount_minor,
 *       description, status, created_by, created_at }, ...
 *   ],
 *   total, limit, offset, has_more
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor   = AuthGuard::requireAdmin();
$pdo     = Db::pdo();

$role     = $actor['role'];
$adminId  = $actor['id'];
$officeId = $actor['office_id'] ?? null;
$teamId   = $actor['team_id']   ?? null;

if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}
if ($role === 'Team Leader' && $teamId === null) {
    ciq_error('forbidden', 'Team Leader account has no team assigned', 403);
}

$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 100;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;
if ($limit < 1)   ciq_error('bad_request', 'limit must be >= 1', 400);
if ($limit > 500) $limit = 500;
if ($offset < 0)  ciq_error('bad_request', 'offset must be >= 0', 400);

$type   = trim((string)($_GET['type']   ?? ''));
$asset  = trim((string)($_GET['asset']  ?? ''));
$status = trim((string)($_GET['status'] ?? ''));
$search = trim((string)($_GET['search'] ?? ''));
$from   = trim((string)($_GET['from']   ?? ''));
$to     = trim((string)($_GET['to']     ?? ''));

$validStatus = ['Pending', 'Completed', 'Failed', 'Reversed'];
if ($status !== '' && !in_array($status, $validStatus, true)) {
    ciq_error('bad_request', 'invalid status value', 400);
}

// --- Silo: only see transactions of users we're allowed to see -------------
$where  = ['u.deleted_at IS NULL'];
$params = [];

switch ($role) {
    case 'Super Admin':
        break;
    case 'Office Manager':
        $where[] = 'u.agent_id IN (
                       SELECT id FROM admins WHERE office_id = :silo_office_id
                    )';
        $params[':silo_office_id'] = $officeId;
        break;
    case 'Team Leader':
        $where[] = 'u.agent_id IN (
                       SELECT id FROM admins WHERE team_id = :silo_team_id
                    )';
        $params[':silo_team_id'] = $teamId;
        break;
    case 'Agent':
        $where[] = 'u.agent_id = :silo_agent_id';
        $params[':silo_agent_id'] = $adminId;
        break;
    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}

if ($type   !== '') { $where[] = 't.type = :type';     $params[':type']   = $type; }
if ($asset  !== '') { $where[] = 't.asset = :asset';   $params[':asset']  = strtoupper($asset); }
if ($status !== '') { $where[] = 't.status = :status'; $params[':status'] = $status; }
if ($from   !== '') { $where[] = 't.created_at >= :from'; $params[':from'] = $from; }
if ($to     !== '') { $where[] = 't.created_at <  :to';   $params[':to']   = $to; }
if ($search !== '') {
    $where[] = '(u.name LIKE :search COLLATE NOCASE
                 OR u.email LIKE :search COLLATE NOCASE
                 OR t.id LIKE :search COLLATE NOCASE)';
    $params[':search'] = '%' . $search . '%';
}

$whereSql = 'WHERE ' . implode(' AND ', $where);
$fromJoin = 'FROM transactions t INNER JOIN users u ON u.id = t.user_id';

$count = $pdo->prepare("SELECT COUNT(*) $fromJoin $whereSql");
$count->execute($params);
$total = (int)$count->fetchColumn();

$list = $pdo->prepare("
    SELECT t.id, t.user_id, t.type, t.asset, t.amount_minor, t.description,
           t.status, t.created_by, t.created_at,
           u.name  AS user_name,
           u.email AS user_email
      $fromJoin
      $whereSql
     ORDER BY t.created_at DESC, t.id DESC
     LIMIT :limit OFFSET :offset
");
foreach ($params as $k => $v) { $list->bindValue($k, $v); }
$list->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$list->bindValue(':offset', $offset, PDO::PARAM_INT);
$list->execute();

$rows = array_map(function (array $r): array {
    return [
        'id'           => $r['id'],
        'user_id'      => $r['user_id'],
        'user_name'    => $r['user_name'],
        'user_email'   => $r['user_email'],
        'type'         => $r['type'],
        'asset'        => $r['asset'],
        'amount_minor' => (int)$r['amount_minor'],
        'description'  => $r['description'],
        'status'       => $r['status'],
        'created_by'   => $r['created_by'],
        'created_at'   => $r['created_at'],
    ];
}, $list->fetchAll());

ciq_json([
    'transactions' => $rows,
    'total'        => $total,
    'limit'        => $limit,
    'offset'       => $offset,
    'has_more'     => ($offset + count($rows)) < $total,
]);
