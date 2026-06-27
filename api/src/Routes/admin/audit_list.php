<?php
declare(strict_types=1);

/**
 * GET /api/admin/audit
 *
 * Reads from the audit_log table. Super Admin only — the trail records what
 * other admins have been doing, so it's intentionally not visible to anyone
 * else (per ARCHITECTURE.md §7).
 *
 * Query params (all optional):
 *   limit            int    default 100, max 500
 *   offset           int    default 0
 *   actor_admin_id   str    filter by who performed the action
 *   target_user_id   str    filter by which client was affected
 *   target_admin_id  str    filter by which admin was affected
 *   action           str    exact action slug (e.g. 'admin.balance_inject') or
 *                           prefix-with-% wildcard (e.g. 'admin.kyc%')
 *   from             str    ISO ts; created_at >= from
 *   to               str    ISO ts; created_at <  to
 *
 * 200: {
 *   entries: [
 *     {
 *       id, action, actor_admin_id, actor_admin_name, actor_role,
 *       target_user_id, target_user_name, target_admin_id, target_admin_name,
 *       before, after, ip, user_agent, created_at
 *     }, ...
 *   ],
 *   total, limit, offset, has_more
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may read the audit log', 403);
}

$pdo = Db::pdo();

$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 100;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;
if ($limit < 1)   { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($offset < 0)  { ciq_error('bad_request', 'offset must be >= 0', 400); }
if ($limit > 500) { $limit = 500; }

$actorId   = trim((string)($_GET['actor_admin_id']  ?? ''));
$targetUid = trim((string)($_GET['target_user_id']  ?? ''));
$targetAid = trim((string)($_GET['target_admin_id'] ?? ''));
$action    = trim((string)($_GET['action']          ?? ''));
$from      = trim((string)($_GET['from']            ?? ''));
$to        = trim((string)($_GET['to']              ?? ''));

$where  = [];
$params = [];
if ($actorId   !== '') { $where[] = 'al.actor_admin_id  = :actor';  $params[':actor']  = $actorId; }
if ($targetUid !== '') { $where[] = 'al.target_user_id  = :tuser';  $params[':tuser']  = $targetUid; }
if ($targetAid !== '') { $where[] = 'al.target_admin_id = :tadmin'; $params[':tadmin'] = $targetAid; }
if ($action    !== '') {
    if (str_contains($action, '%')) {
        $where[] = 'al.action LIKE :action';
        $params[':action'] = $action;
    } else {
        $where[] = 'al.action = :action';
        $params[':action'] = $action;
    }
}
if ($from !== '') { $where[] = 'al.created_at >= :from'; $params[':from'] = $from; }
if ($to   !== '') { $where[] = 'al.created_at <  :to';   $params[':to']   = $to; }

$whereSql = $where ? 'WHERE ' . implode(' AND ', $where) : '';

$count = $pdo->prepare("SELECT COUNT(*) FROM audit_log al $whereSql");
$count->execute($params);
$total = (int)$count->fetchColumn();

// Join out the actor + targets' display names for free so the UI doesn't
// have to fan out to /users and /admins for every row.
$listSql = "
    SELECT
        al.id, al.action, al.actor_role,
        al.actor_admin_id,
        aa.name AS actor_admin_name,
        al.target_user_id,
        tu.name AS target_user_name,
        al.target_admin_id,
        ta.name AS target_admin_name,
        al.before_json, al.after_json,
        al.ip, al.user_agent,
        al.created_at
      FROM audit_log al
      LEFT JOIN admins aa ON aa.id = al.actor_admin_id
      LEFT JOIN users  tu ON tu.id = al.target_user_id
      LEFT JOIN admins ta ON ta.id = al.target_admin_id
      $whereSql
      ORDER BY al.created_at DESC, al.id DESC
      LIMIT :limit OFFSET :offset
";
$list = $pdo->prepare($listSql);
foreach ($params as $k => $v) { $list->bindValue($k, $v); }
$list->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$list->bindValue(':offset', $offset, PDO::PARAM_INT);
$list->execute();
$rows = $list->fetchAll();

$entries = array_map(function (array $r): array {
    return [
        'id'                 => $r['id'],
        'action'             => $r['action'],
        'actor_role'         => $r['actor_role'],
        'actor_admin_id'     => $r['actor_admin_id'],
        'actor_admin_name'   => $r['actor_admin_name'],
        'target_user_id'     => $r['target_user_id'],
        'target_user_name'   => $r['target_user_name'],
        'target_admin_id'    => $r['target_admin_id'],
        'target_admin_name'  => $r['target_admin_name'],
        // Audit JSON columns are stored already-encoded; decode at the boundary
        // so the response is a real object, not a string.
        'before'             => $r['before_json'] !== null ? json_decode($r['before_json'], true) : null,
        'after'              => $r['after_json']  !== null ? json_decode($r['after_json'],  true) : null,
        'ip'                 => $r['ip'],
        'user_agent'         => $r['user_agent'],
        'created_at'         => $r['created_at'],
    ];
}, $rows);

ciq_json([
    'entries'  => $entries,
    'total'    => $total,
    'limit'    => $limit,
    'offset'   => $offset,
    'has_more' => ($offset + count($entries)) < $total,
]);
