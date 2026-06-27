<?php
declare(strict_types=1);

/**
 * GET /api/admin/teams
 *
 * Lists teams visible to the caller (silo per ARCHITECTURE.md §9):
 *   Super Admin  → all teams
 *   Office Mgr   → teams in own office
 *   Team Leader  → only own team
 *   Agent        → only own team (if any)
 *
 * Query params (optional):
 *   office_id  string  filter by office (only honoured for SA; OM/TL/Agent
 *                      are already silo-scoped)
 *
 * 200: { teams: [ { id, name, office_id, max_size, created_at,
 *                   leader_id, leader_name,
 *                   agent_count, lead_count } ] }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;
$teamId   = $actor['team_id']   ?? null;

$where  = [];
$params = [];
$includeDel = (string)($_GET['include_deleted'] ?? '');

if ($includeDel === 'only') {
    if ($role !== 'Super Admin') {
        ciq_error('forbidden', 'only Super Admin may list deleted teams', 403);
    }
    $where[] = 't.deleted_at IS NOT NULL';
} elseif ($includeDel !== '1') {
    $where[] = 't.deleted_at IS NULL';
}

switch ($role) {
    case 'Super Admin':
        $officeFilter = trim((string)($_GET['office_id'] ?? ''));
        if ($officeFilter !== '') {
            $where[] = 't.office_id = :office_filter';
            $params[':office_filter'] = $officeFilter;
        }
        break;

    case 'Office Manager':
        if ($officeId === null) {
            ciq_json(['teams' => []]);
        }
        $where[] = 't.office_id = :scope_office_id';
        $params[':scope_office_id'] = $officeId;
        break;

    case 'Team Leader':
    case 'Agent':
        if ($teamId === null) {
            ciq_json(['teams' => []]);
        }
        $where[] = 't.id = :scope_team_id';
        $params[':scope_team_id'] = $teamId;
        break;

    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}

$whereSql = $where !== [] ? 'WHERE ' . implode(' AND ', $where) : '';

$sql = "
    SELECT
        t.id, t.name, t.office_id, t.max_size, t.created_at, t.deleted_at,
        (SELECT a.id   FROM admins a
            WHERE a.team_id = t.id AND a.role = 'Team Leader'
            ORDER BY a.created_at ASC LIMIT 1) AS leader_id,
        (SELECT a.name FROM admins a
            WHERE a.team_id = t.id AND a.role = 'Team Leader'
            ORDER BY a.created_at ASC LIMIT 1) AS leader_name,
        (SELECT COUNT(*) FROM admins a WHERE a.team_id = t.id AND a.role = 'Agent') AS agent_count,
        (SELECT COUNT(*) FROM users  u
            WHERE u.agent_id IN (SELECT id FROM admins WHERE team_id = t.id))       AS lead_count
    FROM teams t
    $whereSql
    ORDER BY t.name COLLATE NOCASE ASC
";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$rows = $stmt->fetchAll();

$teams = array_map(static function (array $r): array {
    return [
        'id'          => $r['id'],
        'name'        => $r['name'],
        'office_id'   => $r['office_id'],
        'max_size'    => (int)$r['max_size'],
        'created_at'  => $r['created_at'],
        'deleted_at'  => $r['deleted_at'] ?? null,
        'leader_id'   => $r['leader_id'],
        'leader_name' => $r['leader_name'],
        'agent_count' => (int)$r['agent_count'],
        'lead_count'  => (int)$r['lead_count'],
    ];
}, $rows);

ciq_json(['teams' => $teams]);
