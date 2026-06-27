<?php
declare(strict_types=1);

/**
 * GET /api/admin/offices
 *
 * Lists offices visible to the caller (per ARCHITECTURE.md §9 silo rules).
 *
 *   Super Admin  → all offices
 *   Office Mgr   → only their own office
 *   Team Leader  → the office their team belongs to (if any)
 *   Agent        → the office they are assigned to (if any)
 *
 * Each row carries denormalized aggregates so the frontend tables can render
 * without N+1 fan-out:
 *   manager_id, manager_name   — first Office Manager whose office_id matches
 *   team_count                 — COUNT(teams)
 *   agent_count                — COUNT(admins WHERE role='Agent')
 *   lead_count                 — COUNT(users WHERE agent in this office)
 *
 * 200: { offices: [ { id, name, created_at, manager_id, manager_name,
 *                     team_count, agent_count, lead_count } ] }
 * 401/403: standard
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;
$includeDel = (string)($_GET['include_deleted'] ?? '');

$where  = [];
$params = [];

if ($includeDel === 'only') {
    if ($role !== 'Super Admin') {
        ciq_error('forbidden', 'only Super Admin may list deleted offices', 403);
    }
    $where[] = 'o.deleted_at IS NOT NULL';
} elseif ($includeDel !== '1') {
    $where[] = 'o.deleted_at IS NULL';
}

switch ($role) {
    case 'Super Admin':
        // No restriction.
        break;

    case 'Office Manager':
    case 'Team Leader':
    case 'Agent':
        if ($officeId === null) {
            // Caller has no office assignment — return empty list rather than 403,
            // since that's a benign "nothing to see" state for these roles.
            ciq_json(['offices' => []]);
        }
        $where[] = 'o.id = :scope_office_id';
        $params[':scope_office_id'] = $officeId;
        break;

    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}

// One query: aggregate sub-selects keep the row count = office count.
$sql = "
    SELECT
        o.id,
        o.name,
        o.created_at,
        o.deleted_at,
        (SELECT a.id   FROM admins a
            WHERE a.office_id = o.id AND a.role = 'Office Manager'
            ORDER BY a.created_at ASC LIMIT 1)         AS manager_id,
        (SELECT a.name FROM admins a
            WHERE a.office_id = o.id AND a.role = 'Office Manager'
            ORDER BY a.created_at ASC LIMIT 1)         AS manager_name,
        (SELECT COUNT(*) FROM teams  t WHERE t.office_id = o.id)        AS team_count,
        (SELECT COUNT(*) FROM admins a WHERE a.office_id = o.id AND a.role = 'Agent') AS agent_count,
        (SELECT COUNT(*) FROM users  u
            WHERE u.agent_id IN (SELECT id FROM admins WHERE office_id = o.id)) AS lead_count
    FROM offices o
    " . ($where ? 'WHERE ' . implode(' AND ', $where) : '') . "
    ORDER BY o.name COLLATE NOCASE ASC
";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);
$rows = $stmt->fetchAll();

$offices = array_map(static function (array $r): array {
    return [
        'id'           => $r['id'],
        'name'         => $r['name'],
        'created_at'   => $r['created_at'],
        'deleted_at'   => $r['deleted_at'] ?? null,
        'manager_id'   => $r['manager_id'],
        'manager_name' => $r['manager_name'],
        'team_count'   => (int)$r['team_count'],
        'agent_count'  => (int)$r['agent_count'],
        'lead_count'   => (int)$r['lead_count'],
    ];
}, $rows);

ciq_json(['offices' => $offices]);
