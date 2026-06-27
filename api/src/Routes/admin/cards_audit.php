<?php
declare(strict_types=1);

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager', 'Team Leader', 'Agent'], true)) {
    ciq_error('forbidden', 'staff access required', 403);
}

$pdo = Db::pdo();

$limit  = isset($_GET['limit'])  ? max(1, min(500, (int)$_GET['limit']))  : 100;
$offset = isset($_GET['offset']) ? max(0, (int)$_GET['offset']) : 0;
$userId = trim((string)($_GET['user_id'] ?? ''));

$visible = [];
switch ($actor['role']) {
    case 'Super Admin':
        $visible = null;
        break;
    case 'Office Manager':
        $stmt = $pdo->prepare(
            'SELECT u.id FROM users u JOIN admins a ON a.id = u.agent_id WHERE a.office_id = :s'
        );
        $stmt->execute([':s' => (string)($actor['office_id'] ?? '')]);
        $visible = array_column($stmt->fetchAll(), 'id');
        break;
    case 'Team Leader':
        $stmt = $pdo->prepare(
            'SELECT u.id FROM users u JOIN admins a ON a.id = u.agent_id WHERE a.team_id = :s'
        );
        $stmt->execute([':s' => (string)($actor['team_id'] ?? '')]);
        $visible = array_column($stmt->fetchAll(), 'id');
        break;
    case 'Agent':
    default:
        $stmt = $pdo->prepare('SELECT id FROM users WHERE agent_id = :s');
        $stmt->execute([':s' => (string)$actor['id']]);
        $visible = array_column($stmt->fetchAll(), 'id');
        break;
}

if ($visible !== null && empty($visible)) {
    ciq_json(['entries' => [], 'total' => 0, 'limit' => $limit, 'offset' => $offset, 'has_more' => false]);
}

$where  = ["(al.action LIKE 'admin.card%' OR al.action LIKE 'client.card%')"];
$params = [];

if ($userId !== '') {
    if ($visible !== null && !in_array($userId, $visible, true)) {
        ciq_error('forbidden', 'user not visible to this admin', 403);
    }
    $where[]            = 'al.target_user_id = :uid';
    $params[':uid']     = $userId;
} elseif ($visible !== null) {
    $marks = [];
    foreach ($visible as $i => $vid) {
        $key            = ":v$i";
        $marks[]        = $key;
        $params[$key]   = $vid;
    }
    $where[] = 'al.target_user_id IN (' . implode(',', $marks) . ')';
}

$whereSql = 'WHERE ' . implode(' AND ', $where);

$count = $pdo->prepare("SELECT COUNT(*) FROM audit_log al $whereSql");
foreach ($params as $k => $v) $count->bindValue($k, $v);
$count->execute();
$total = (int)$count->fetchColumn();

$listSql = "
    SELECT al.id, al.action, al.actor_role,
           al.actor_admin_id, aa.name AS actor_admin_name,
           al.target_user_id, tu.name AS target_user_name,
           al.before_json, al.after_json,
           al.created_at
      FROM audit_log al
      LEFT JOIN admins aa ON aa.id = al.actor_admin_id
      LEFT JOIN users  tu ON tu.id = al.target_user_id
      $whereSql
      ORDER BY al.created_at DESC, al.id DESC
      LIMIT :limit OFFSET :offset
";
$list = $pdo->prepare($listSql);
foreach ($params as $k => $v) $list->bindValue($k, $v);
$list->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$list->bindValue(':offset', $offset, PDO::PARAM_INT);
$list->execute();
$rows = $list->fetchAll();

$entries = array_map(function (array $r): array {
    return [
        'id'                => $r['id'],
        'action'            => $r['action'],
        'actor_role'        => $r['actor_role'],
        'actor_admin_id'    => $r['actor_admin_id'],
        'actor_admin_name'  => $r['actor_admin_name'],
        'target_user_id'    => $r['target_user_id'],
        'target_user_name'  => $r['target_user_name'],
        'before'            => $r['before_json'] !== null ? json_decode($r['before_json'], true) : null,
        'after'             => $r['after_json']  !== null ? json_decode($r['after_json'],  true) : null,
        'created_at'        => $r['created_at'],
    ];
}, $rows);

ciq_json([
    'entries'  => $entries,
    'total'    => $total,
    'limit'    => $limit,
    'offset'   => $offset,
    'has_more' => ($offset + count($entries)) < $total,
]);
