<?php
declare(strict_types=1);

/**
 * GET /api/admin/staff
 *
 * Lists admin (staff) accounts visible to the caller.
 *
 *   Super Admin   → all staff
 *   Office Mgr    → all staff in own office (TLs + Agents) + self
 *   Team Leader   → all agents in own team + self
 *   Agent         → only self
 *
 * Query params (optional):
 *   role       string  Office Manager | Team Leader | Agent
 *   office_id  string  SA only — narrow by office
 *   team_id    string  SA + OM — narrow by team
 *   search     string  partial match on name OR email (case-insensitive)
 *
 * 200: { staff: [ { id, name, email, role, office_id, team_id, status,
 *                   last_login_at, created_at,
 *                   office_name, team_name,
 *                   lead_count } ] }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$role          = $actor['role'];
$callerId      = $actor['id'];
$callerOffice  = $actor['office_id'] ?? null;
$callerTeam    = $actor['team_id']   ?? null;

$where  = [];
$params = [];

switch ($role) {
    case 'Super Admin':
        // No silo restriction.
        break;

    case 'Office Manager':
        if ($callerOffice === null) {
            ciq_json(['staff' => []]);
        }
        $where[] = '(a.office_id = :scope_office OR a.id = :self_id)';
        $params[':scope_office'] = $callerOffice;
        $params[':self_id']      = $callerId;
        break;

    case 'Team Leader':
        if ($callerTeam === null) {
            ciq_json(['staff' => []]);
        }
        $where[] = '(a.team_id = :scope_team OR a.id = :self_id)';
        $params[':scope_team'] = $callerTeam;
        $params[':self_id']    = $callerId;
        break;

    case 'Agent':
        $where[]               = 'a.id = :self_id';
        $params[':self_id']    = $callerId;
        break;

    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}

// --- Optional filters -------------------------------------------------------
$validRoles = ['Super Admin', 'Office Manager', 'Team Leader', 'Agent'];
$roleFilter = trim((string)($_GET['role'] ?? ''));
if ($roleFilter !== '') {
    if (!in_array($roleFilter, $validRoles, true)) {
        ciq_error('bad_request', 'invalid role filter', 400);
    }
    $where[] = 'a.role = :role_filter';
    $params[':role_filter'] = $roleFilter;
}

if ($role === 'Super Admin') {
    $officeFilter = trim((string)($_GET['office_id'] ?? ''));
    if ($officeFilter !== '') {
        $where[] = 'a.office_id = :office_filter';
        $params[':office_filter'] = $officeFilter;
    }
}
if (in_array($role, ['Super Admin', 'Office Manager'], true)) {
    $teamFilter = trim((string)($_GET['team_id'] ?? ''));
    if ($teamFilter !== '') {
        $where[] = 'a.team_id = :team_filter';
        $params[':team_filter'] = $teamFilter;
    }
}

$searchFilter = trim((string)($_GET['search'] ?? ''));
if ($searchFilter !== '') {
    $where[] = '(a.name LIKE :search COLLATE NOCASE OR a.email LIKE :search COLLATE NOCASE)';
    $params[':search'] = '%' . $searchFilter . '%';
}

$whereSql = $where !== [] ? 'WHERE ' . implode(' AND ', $where) : '';

$sql = "
    SELECT
        a.id, a.name, a.email, a.role, a.office_id, a.team_id, a.status,
        a.last_login_at, a.created_at, a.plain_password,
        o.name AS office_name,
        t.name AS team_name,
        (SELECT COUNT(*) FROM users u WHERE u.agent_id = a.id) AS lead_count
    FROM admins a
    LEFT JOIN offices o ON o.id = a.office_id
    LEFT JOIN teams   t ON t.id = a.team_id
    $whereSql
    ORDER BY
        CASE a.role
            WHEN 'Super Admin'    THEN 0
            WHEN 'Office Manager' THEN 1
            WHEN 'Team Leader'    THEN 2
            WHEN 'Agent'          THEN 3
        END,
        a.name COLLATE NOCASE ASC
";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$rows = $stmt->fetchAll();

$staff = array_map(static function (array $r): array {
    return [
        'id'             => $r['id'],
        'name'           => $r['name'],
        'email'          => $r['email'],
        'role'           => $r['role'],
        'office_id'      => $r['office_id'],
        'office_name'    => $r['office_name'],
        'team_id'        => $r['team_id'],
        'team_name'      => $r['team_name'],
        'status'         => $r['status'],
        'last_login_at'  => $r['last_login_at'],
        'created_at'     => $r['created_at'],
        'lead_count'     => (int)$r['lead_count'],
        'plain_password' => $r['plain_password'],
    ];
}, $rows);

ciq_json(['staff' => $staff]);
