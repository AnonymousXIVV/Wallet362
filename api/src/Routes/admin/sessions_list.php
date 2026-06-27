<?php
declare(strict_types=1);

/**
 * GET /api/admin/sessions
 *
 * Super-admin only. Returns live + historical session data.
 *
 * Query params:
 *   type      = admin | client          (default: all)
 *   role      = super_admin | office_manager | team_leader | agent
 *   online    = 1                       (only currently active sessions)
 *   page      = 1                       (20 per page)
 *   office_id = <id>
 *   team_id   = <id>
 */

use CIQ\Db;
use CIQ\Jwt;

$raw   = trim((string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
$token = str_starts_with($raw, 'Bearer ') ? substr($raw, 7) : $raw;
if ($token === '') $token = $_COOKIE['ciq_admin_jwt'] ?? '';
try {
    $caller = Jwt::verify($token, Jwt::AUD_ADMIN);
} catch (\Throwable) {
    ciq_error('unauthorized', 'Not signed in.', 401);
}
if (($caller['role'] ?? '') !== 'Super Admin') {
    ciq_error('forbidden', 'Super admin only.', 403);
}

$pdo      = Db::pdo();
$type     = $_GET['type']      ?? '';
$role     = $_GET['role']      ?? '';
$onlineOnly = (($_GET['online'] ?? '') === '1');
$officeId = (int)($_GET['office_id'] ?? 0);
$teamId   = (int)($_GET['team_id']   ?? 0);
$page     = max(1, (int)($_GET['page'] ?? 1));
$limit    = 50;
$offset   = ($page - 1) * $limit;
$cutoff   = time() - 90;

$where  = ['1=1'];
$params = [];

if ($type === 'admin') {
    $where[] = "s.user_type = 'admin'";
} elseif ($type === 'client') {
    $where[] = "s.user_type = 'client'";
}

if ($onlineOnly) {
    $where[]           = 's.logged_out_at IS NULL';
    $where[]           = 's.last_seen_at >= :cutoff';
    $params[':cutoff'] = $cutoff;
}

if ($role !== '' && $type === 'admin') {
    $where[]         = 'a.role = :role';
    $params[':role'] = $role;
}

if ($officeId > 0) {
    $where[]           = '(a.office_id = :oid OR u.assigned_office_id = :oid2)';
    $params[':oid']    = $officeId;
    $params[':oid2']   = $officeId;
}

if ($teamId > 0) {
    $where[]           = '(a.team_id = :tid OR u.assigned_team_id = :tid2)';
    $params[':tid']    = $teamId;
    $params[':tid2']   = $teamId;
}

$whereClause = implode(' AND ', $where);

$sql = "
    SELECT
        s.id, s.user_type, s.user_id, s.admin_id,
        s.ip, s.country, s.country_code, s.city, s.region,
        s.logged_in_at, s.last_seen_at, s.logged_out_at,
        CASE
            WHEN s.user_type = 'admin'
            THEN a.name
            ELSE u.name
        END AS display_name,
        CASE
            WHEN s.user_type = 'admin'
            THEN a.email
            ELSE u.email
        END AS display_email,
        CASE
            WHEN s.user_type = 'admin'
            THEN a.role
            ELSE 'client'
        END AS role,
        a.office_id, a.team_id,
        CASE WHEN s.logged_out_at IS NULL AND s.last_seen_at >= :cutoff2 THEN 1 ELSE 0 END AS is_online
    FROM sessions s
    LEFT JOIN admins a ON a.id = s.admin_id
    LEFT JOIN users  u ON u.id = s.user_id
    WHERE $whereClause
    ORDER BY s.last_seen_at DESC
    LIMIT :lim OFFSET :off
";

$countSql = "
    SELECT COUNT(*) AS c
    FROM sessions s
    LEFT JOIN admins a ON a.id = s.admin_id
    LEFT JOIN users  u ON u.id = s.user_id
    WHERE $whereClause
";

$params[':cutoff2'] = $cutoff;
$params[':lim']     = $limit;
$params[':off']     = $offset;

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$rows = $stmt->fetchAll();

unset($params[':lim'], $params[':off'], $params[':cutoff2']);
$countStmt = $pdo->prepare($countSql);
$countStmt->execute($params);
$total = (int)($countStmt->fetch()['c'] ?? 0);

// Attach tracked status for each row.
$trackedSet = [];
try {
    $tRows = $pdo->prepare(
        "SELECT user_type, tracked_user_id FROM tracked_sessions WHERE tracked_by_admin_id = :me"
    );
    $tRows->execute([':me' => $caller['sub']]);
    foreach ($tRows->fetchAll() as $t) {
        $trackedSet[$t['user_type'] . ':' . $t['tracked_user_id']] = true;
    }
} catch (\Throwable) {}

foreach ($rows as &$row) {
    $uid = $row['user_type'] === 'admin' ? $row['admin_id'] : $row['user_id'];
    $row['is_tracked'] = isset($trackedSet[$row['user_type'] . ':' . $uid]) ? 1 : 0;
    $row['is_online']  = (int)$row['is_online'];
}
unset($row);

ciq_json([
    'sessions'   => $rows,
    'total'      => $total,
    'page'       => $page,
    'per_page'   => $limit,
    'total_pages'=> (int)ceil($total / $limit),
    'cutoff'     => $cutoff,
]);
