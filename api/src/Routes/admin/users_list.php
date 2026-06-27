<?php
declare(strict_types=1);

/**
 * GET /api/admin/users
 *
 * Returns a paginated, filtered list of client accounts scoped to the caller's
 * role (the "silo" rule from ARCHITECTURE.md §9.3):
 *
 *   Super Admin  → all users
 *   Office Mgr   → users whose assigned agent belongs to the caller's office
 *   Team Leader  → users whose assigned agent belongs to the caller's team
 *   Agent        → only users directly assigned to the caller
 *
 * Query params (all optional):
 *   limit      int     default 50, max 200
 *   offset     int     default 0
 *   search     string  partial match on name OR email (case-insensitive)
 *   kyc_status string  exact match: Not Submitted | Under Review | Failed | Approved
 *   status     string  exact match: Active | Suspended | Blocked
 *   agent_id   string  filter by specific agent (SA/OM/TL only — Agents are
 *                      always locked to themselves)
 *
 * 200: {
 *   users: [
 *     {
 *       id, name, email, phone, country, kyc_status, status,
 *       agent_id, agent_name,    ← agent_name is null when unassigned
 *       created_at, updated_at,
 *       balances: {
 *         fiat_minor, fiat_currency, btc_sat, eth_wei_e9, usdt_minor, card_minor,
 *         updated_at
 *       }                        ← null when no balances row exists yet
 *     }, ...
 *   ],
 *   total:    <int>
 *   limit:    <int>
 *   offset:   <int>
 *   has_more: <bool>
 * }
 * 400: invalid query param
 * 401: missing / invalid / expired token
 * 403: account disabled, or OM/TL missing required office/team assignment
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$role      = $actor['role'];
$adminId   = $actor['id'];
$officeId  = $actor['office_id'] ?? null;
$teamId    = $actor['team_id']   ?? null;

// --- Guard: OM must have an office, TL must have a team ---------------------
if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}
if ($role === 'Team Leader' && $teamId === null) {
    ciq_error('forbidden', 'Team Leader account has no team assigned', 403);
}

// --- Parse + validate query params -----------------------------------------
$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 50;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;

if ($limit < 1)   { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($limit > 200) { $limit = 200; }
if ($offset < 0)  { ciq_error('bad_request', 'offset must be >= 0', 400); }

$search    = trim((string)($_GET['search']     ?? ''));
$kycFilter = trim((string)($_GET['kyc_status'] ?? ''));
$stFilter  = trim((string)($_GET['status']     ?? ''));
$agentFilter = trim((string)($_GET['agent_id'] ?? ''));

$validKyc    = ['Not Submitted', 'Under Review', 'Failed', 'Approved'];
$validStatus = ['Active', 'Suspended', 'Blocked'];

if ($kycFilter !== '' && !in_array($kycFilter, $validKyc, true)) {
    ciq_error('bad_request', 'invalid kyc_status value', 400);
}
if ($stFilter !== '' && !in_array($stFilter, $validStatus, true)) {
    ciq_error('bad_request', 'invalid status value', 400);
}

// `include_deleted=1` lets SAs see the recycle bin; `only_deleted=1` shows
// just the trash. Default: hide soft-deleted rows entirely.
$includeDeleted = ((string)($_GET['include_deleted'] ?? '') === '1');
$onlyDeleted    = ((string)($_GET['only_deleted']    ?? '') === '1');
if (($includeDeleted || $onlyDeleted) && $role !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may view deleted users', 403);
}

// --- Build role-based silo WHERE clause ------------------------------------
// We always start with the silo condition then append optional filters.
$where  = [];
$params = [];

// Soft-delete visibility (E18). Default: live only.
if ($onlyDeleted) {
    $where[] = 'u.deleted_at IS NOT NULL';
} elseif (!$includeDeleted) {
    $where[] = 'u.deleted_at IS NULL';
}

switch ($role) {
    case 'Super Admin':
        // No row-level scope restriction — sees all users.
        break;

    case 'Office Manager':
        // Users whose assigned agent is in this manager's office.
        $where[]              = 'u.agent_id IN (
                                    SELECT id FROM admins
                                     WHERE office_id = :silo_office_id
                                  )';
        $params[':silo_office_id'] = $officeId;
        break;

    case 'Team Leader':
        // Users whose assigned agent is in this leader's team.
        $where[]             = 'u.agent_id IN (
                                    SELECT id FROM admins
                                     WHERE team_id = :silo_team_id
                                  )';
        $params[':silo_team_id'] = $teamId;
        break;

    case 'Agent':
        // Only own leads — agent_id filter is locked to self, ignoring any
        // agent_id query param the caller might try to pass.
        $where[]           = 'u.agent_id = :silo_agent_id';
        $params[':silo_agent_id'] = $adminId;
        $agentFilter = '';  // prevent the optional agent_id block below from overriding
        break;

    default:
        ciq_error('forbidden', 'unrecognised admin role', 403);
}

// --- Optional filters -------------------------------------------------------
if ($search !== '') {
    $where[]          = "(u.name LIKE :search COLLATE NOCASE OR u.email LIKE :search COLLATE NOCASE)";
    $params[':search'] = '%' . $search . '%';
}
if ($kycFilter !== '') {
    $where[]             = 'u.kyc_status = :kyc_status';
    $params[':kyc_status'] = $kycFilter;
}
if ($stFilter !== '') {
    $where[]           = 'u.status = :status';
    $params[':status'] = $stFilter;
}
// Only SA / OM / TL may filter by a specific agent (Agent is already locked).
if ($agentFilter !== '' && in_array($role, ['Super Admin', 'Office Manager', 'Team Leader'], true)) {
    $where[]              = 'u.agent_id = :agent_filter';
    $params[':agent_filter'] = $agentFilter;
}

$whereSql = $where !== [] ? 'WHERE ' . implode(' AND ', $where) : '';

// --- Base query fragments ---------------------------------------------------
// LEFT JOIN balances so users with no balances row still appear.
// LEFT JOIN admins to surface the assigned agent's display name.
$fromJoins = "
    FROM users u
    LEFT JOIN balances b ON b.user_id = u.id
    LEFT JOIN admins   a ON a.id      = u.agent_id
";

// --- Total (filtered, for correct pager) -----------------------------------
$countStmt = $pdo->prepare("SELECT COUNT(*) $fromJoins $whereSql");
$countStmt->execute($params);
$total = (int)$countStmt->fetchColumn();

// --- Page ------------------------------------------------------------------
$listStmt = $pdo->prepare("
    SELECT
        u.id, u.name, u.email, u.phone, u.country,
        u.kyc_status, u.status, u.agent_id,
        u.client_password,
        a.name   AS agent_name,
        u.created_at, u.updated_at, u.deleted_at,

        b.fiat_minor,
        b.fiat_currency,
        b.btc_sat,
        b.eth_wei_e9,
        b.usdt_minor,
        b.card_minor,
        b.updated_at AS balances_updated_at

    $fromJoins
    $whereSql
    ORDER BY u.created_at DESC, u.id DESC
    LIMIT :limit OFFSET :offset
");

foreach ($params as $k => $v) {
    $listStmt->bindValue($k, $v);
}
$listStmt->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$listStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$listStmt->execute();
$rows = $listStmt->fetchAll();

// --- Shape the response ----------------------------------------------------
// Lift the flat balances columns into a nested object (or null if the user
// has no balances row yet — balances_updated_at will be null in that case).
$users = array_map(function (array $row): array {
    $hasBalances = $row['balances_updated_at'] !== null;

    $user = [
        'id'         => $row['id'],
        'name'       => $row['name'],
        'email'      => $row['email'],
        'phone'      => $row['phone'],
        'country'    => $row['country'],
        'kyc_status' => $row['kyc_status'],
        'status'     => $row['status'],
        'client_password' => $row['client_password'] ?? null,
        'agent_id'   => $row['agent_id'],
        'agent_name' => $row['agent_name'],
        'created_at' => $row['created_at'],
        'updated_at' => $row['updated_at'],
        'deleted_at' => $row['deleted_at'] ?? null,
        'balances'   => $hasBalances ? [
            'fiat_minor'     => (int)$row['fiat_minor'],
            'fiat_currency'  => $row['fiat_currency'],
            'btc_sat'        => (int)$row['btc_sat'],
            'eth_wei_e9'     => (int)$row['eth_wei_e9'],
            'usdt_minor'     => (int)$row['usdt_minor'],
            'card_minor'     => (int)$row['card_minor'],
            'updated_at'     => $row['balances_updated_at'],
        ] : null,
    ];

    return $user;
}, $rows);

ciq_json([
    'users'    => $users,
    'total'    => $total,
    'limit'    => $limit,
    'offset'   => $offset,
    'has_more' => ($offset + count($users)) < $total,
]);
