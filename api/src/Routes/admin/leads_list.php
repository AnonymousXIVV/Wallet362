<?php
declare(strict_types=1);

/**
 * GET /api/admin/leads
 *
 * Paginated, filtered list of people from the unified `users` table,
 * scoped to the caller's role (see CIQ\Lib\LeadSilo). Mirrors the shape
 * the existing CRM panels expect: one row per person with both pipeline
 * columns (stage, funnel, agent assignment) and account columns
 * (kyc_status, balance), plus a `comment_history` array (newest first,
 * capped at 20) and a `status_history` array.
 *
 * Query params (all optional):
 *   limit              int    default 100, max 500
 *   offset             int    default 0
 *   search             str    matches first/last/email (case-insensitive)
 *   stage              str    exact match against users.stage
 *   office_id          str    filter to a specific office
 *   team_id            str    filter to a specific team
 *   agent_id           str    filter to a specific agent (or "" for unassigned)
 *   unassigned_level   str    one of office|team|agent
 *   include_deleted    "1" | "only"
 */

use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$role     = $actor['role'];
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
if ($limit  < 1) ciq_error('bad_request', 'limit must be >= 1', 400);
if ($limit  > 10000) $limit = 10000;
if ($offset < 0) ciq_error('bad_request', 'offset must be >= 0', 400);

$search        = trim((string)($_GET['search']           ?? ''));
$stage         = trim((string)($_GET['stage']            ?? ''));
$officeFilter  = trim((string)($_GET['office_id']        ?? ''));
$teamFilter    = trim((string)($_GET['team_id']          ?? ''));
$agentFilter   = $_GET['agent_id']         ?? null;
$unassigned    = trim((string)($_GET['unassigned_level'] ?? ''));
$includeDel    = (string)($_GET['include_deleted']       ?? '');

if ($includeDel !== '' && $role !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may view deleted leads', 403);
}
if ($unassigned !== '' && !in_array($unassigned, ['office','team','agent'], true)) {
    ciq_error('bad_request', 'unassigned_level must be office|team|agent', 400);
}

$silo = LeadSilo::whereForList($actor);
$where  = [$silo['sql']];
$params = $silo['params'];

if ($includeDel === 'only') {
    $where[] = 'l.deleted_at IS NOT NULL';
} elseif ($includeDel !== '1') {
    $where[] = 'l.deleted_at IS NULL';
}

if ($search !== '') {
    $where[]            = '(l.first_name LIKE :q COLLATE NOCASE
                          OR l.last_name  LIKE :q COLLATE NOCASE
                          OR l.email      LIKE :q COLLATE NOCASE
                          OR l.phone      LIKE :q COLLATE NOCASE
                          OR l.id         LIKE :q COLLATE NOCASE
                          OR (l.first_name || \' \' || l.last_name) LIKE :q COLLATE NOCASE)';
    $params[':q']       = '%' . $search . '%';
}
if ($stage !== '') {
    $where[]            = 'l.stage = :stage';
    $params[':stage']   = $stage;
}
if ($officeFilter !== '') {
    $where[]                  = 'l.assigned_office_id = :off';
    $params[':off']           = $officeFilter;
}
if ($teamFilter !== '') {
    $where[]                  = 'l.assigned_team_id = :tm';
    $params[':tm']            = $teamFilter;
}
if ($agentFilter !== null) {
    if ($agentFilter === '') {
        $where[] = 'l.agent_id IS NULL';
    } else {
        $where[]              = 'l.agent_id = :ag';
        $params[':ag']        = (string)$agentFilter;
    }
}
if ($unassigned === 'office') {
    $where[] = 'l.assigned_office_id IS NULL';
} elseif ($unassigned === 'team') {
    $where[] = 'l.assigned_office_id IS NOT NULL AND l.assigned_team_id IS NULL';
} elseif ($unassigned === 'agent') {
    $where[] = 'l.assigned_team_id IS NOT NULL AND l.agent_id IS NULL';
}

$whereSql = 'WHERE ' . implode(' AND ', $where);

$countStmt = $pdo->prepare("SELECT COUNT(*) FROM users l $whereSql");
$countStmt->execute($params);
$total = (int)$countStmt->fetchColumn();

$listStmt = $pdo->prepare("
    SELECT
        l.id, l.first_name, l.last_name, l.name, l.email, l.phone,
        l.country, l.country_code, l.stage, l.funnel, l.affiliate,
        l.client_password, l.assigned_by,
        l.assigned_office_id, l.assigned_team_id, l.agent_id,
        l.kyc_status, l.status, l.trades_enabled, l.cards_enabled,
        l.last_comment_date, l.registered_date, l.appointments,
        l.deleted_at, l.created_at, l.updated_at,
        a.name AS assigned_agent_name,
        b.fiat_minor, b.fiat_currency, b.btc_sat, b.eth_wei_e9,
        b.usdt_minor, b.card_minor
      FROM users l
      LEFT JOIN admins   a ON a.id = l.agent_id
      LEFT JOIN balances b ON b.user_id = l.id
      $whereSql
     ORDER BY l.created_at DESC, l.id DESC
     LIMIT :limit OFFSET :offset
");
foreach ($params as $k => $v) $listStmt->bindValue($k, $v);
$listStmt->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$listStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$listStmt->execute();
$rows = $listStmt->fetchAll();

$ids = array_column($rows, 'id');
$commentsByLead = [];
$statusByLead   = [];

if ($ids !== []) {
    $placeholders = implode(',', array_fill(0, count($ids), '?'));

    $cStmt = $pdo->prepare(
        "SELECT id, user_id AS lead_id, text, by_admin_id, by_name, created_at
           FROM user_comments
          WHERE user_id IN ($placeholders)
          ORDER BY created_at DESC, id DESC"
    );
    $cStmt->execute($ids);
    foreach ($cStmt->fetchAll() as $c) {
        $lid = $c['lead_id'];
        if (!isset($commentsByLead[$lid])) $commentsByLead[$lid] = [];
        if (count($commentsByLead[$lid]) >= 20) continue;
        $commentsByLead[$lid][] = $c;
    }

    $sStmt = $pdo->prepare(
        "SELECT id, user_id AS lead_id, from_stage, to_stage, by_admin_id, by_name, created_at
           FROM user_status_history
          WHERE user_id IN ($placeholders)
          ORDER BY created_at ASC, id ASC"
    );
    $sStmt->execute($ids);
    foreach ($sStmt->fetchAll() as $s) {
        $lid = $s['lead_id'];
        if (!isset($statusByLead[$lid])) $statusByLead[$lid] = [];
        if (count($statusByLead[$lid]) >= 20) continue;
        $statusByLead[$lid][] = $s;
    }
}

$leads = array_map(function (array $row) use ($commentsByLead, $statusByLead): array {
    return [
        'id'                  => $row['id'],
        'first_name'          => $row['first_name'],
        'last_name'           => $row['last_name'],
        'name'                => $row['name'],
        'email'               => $row['email'],
        'phone'               => $row['phone'],
        'country'             => $row['country'],
        'country_code'        => $row['country_code'],
        'stage'               => $row['stage'],
        'funnel'              => $row['funnel'],
        'affiliate'           => $row['affiliate'],
        'client_password'     => $row['client_password'],
        'kyc_status'          => $row['kyc_status'],
        'status'              => $row['status'],
        'trades_enabled'      => (int)($row['trades_enabled'] ?? 1) === 1,
        'cards_enabled'       => (int)($row['cards_enabled']  ?? 1) === 1,
        'assigned_office_id'  => $row['assigned_office_id'],
        'assigned_team_id'    => $row['assigned_team_id'],
        'assigned_agent_id'   => $row['agent_id'],
        'assigned_agent_name' => $row['assigned_agent_name'],
        'assigned_by'         => $row['assigned_by'],
        'last_comment_date'   => $row['last_comment_date'],
        'registered_date'     => $row['registered_date'],
        'deleted_at'          => $row['deleted_at'],
        'created_at'          => $row['created_at'],
        'updated_at'          => $row['updated_at'],
        'balance'             => [
            'fiat_minor'    => (int)($row['fiat_minor']    ?? 0),
            'fiat_currency' =>      ($row['fiat_currency'] ?? 'USD'),
            'btc_sat'       => (int)($row['btc_sat']       ?? 0),
            'eth_wei_e9'    => (int)($row['eth_wei_e9']    ?? 0),
            'usdt_minor'    => (int)($row['usdt_minor']    ?? 0),
            'card_minor'    => (int)($row['card_minor']    ?? 0),
        ],
        'comment_history'     => $commentsByLead[$row['id']] ?? [],
        'status_history'      => $statusByLead[$row['id']]   ?? [],
        'appointments'        => json_decode((string)($row['appointments'] ?? '[]'), true) ?: [],
    ];
}, $rows);

$hasMore = ($offset + count($leads)) < $total;
ciq_json([
    'leads'    => $leads,
    'total'    => $total,
    'limit'    => $limit,
    'offset'   => $offset,
    'has_more' => $hasMore,
    'hasMore'  => $hasMore,
]);
