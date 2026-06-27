<?php
declare(strict_types=1);

/**
 * GET /api/client/transactions
 *
 * Returns this user's transactions with server-side pagination + filters.
 *
 * Query params (all optional):
 *   limit   int  default 50, max 200    page size
 *   offset  int  default 0              row offset
 *   type    str  e.g. "Deposit"         exact match against transactions.type
 *   asset   str  e.g. "BTC"             exact match against transactions.asset
 *   from    str  ISO date (YYYY-MM-DD)  inclusive lower bound on created_at
 *   to      str  ISO date (YYYY-MM-DD)  inclusive upper bound on created_at
 *
 * Ordering is `(created_at DESC, id DESC)` — same composite the
 * `idx_tx_user_time` index covers, so the LIMIT/OFFSET window stays cheap
 * even when an account accumulates thousands of rows.
 *
 * 200: {
 *   transactions: [
 *     { id, type, asset, amount_minor, description, status, created_at }, ...
 *   ],
 *   total:    <int>   total rows matching the filter (NOT just this page)
 *   limit:    <int>
 *   offset:   <int>
 *   has_more: <bool>  true when offset + page < total
 * }
 * 400: invalid query param (e.g. negative limit/offset)
 * 401: missing / invalid / expired token, or wrong audience
 * 403: account suspended / blocked
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

// --- Parse + validate query params ----------------------------------------
$limit  = isset($_GET['limit'])  ? (int)$_GET['limit']  : 50;
$offset = isset($_GET['offset']) ? (int)$_GET['offset'] : 0;

if ($limit < 1)   { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($limit > 200) { $limit = 200; }                       // hard cap, silent clamp
if ($offset < 0)  { ciq_error('bad_request', 'offset must be >= 0', 400); }

$type  = isset($_GET['type'])  ? trim((string)$_GET['type'])  : '';
$asset = isset($_GET['asset']) ? trim((string)$_GET['asset']) : '';
$from  = isset($_GET['from'])  ? trim((string)$_GET['from'])  : '';
$to    = isset($_GET['to'])    ? trim((string)$_GET['to'])    : '';

if ($from !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $from)) {
    ciq_error('bad_request', 'from must be YYYY-MM-DD', 400);
}
if ($to !== '' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $to)) {
    ciq_error('bad_request', 'to must be YYYY-MM-DD', 400);
}

// Build WHERE clause incrementally so empty filters add no SQL noise.
// hidden = 0 ensures admin-hidden transactions never appear in client view.
$where  = ['user_id = :uid', '(hidden = 0 OR hidden IS NULL)'];
$params = [':uid' => $user['id']];
if ($type !== '') {
    // Both 'Withdraw' (admin balance inject) and 'Withdrawal' (client withdrawal route)
    // are valid stored values. Match either when the caller requests one of them.
    if ($type === 'Withdrawal' || $type === 'Withdraw') {
        $where[] = "(type = 'Withdrawal' OR type = 'Withdraw')";
    } else {
        $where[] = 'type = :type';
        $params[':type'] = $type;
    }
}
if ($asset !== '') {
    $where[] = 'asset = :asset';
    $params[':asset'] = $asset;
}
if ($from !== '') {
    $where[] = 'created_at >= :from';
    $params[':from'] = $from . 'T00:00:00Z';
}
if ($to !== '') {
    $where[] = 'created_at <= :to';
    $params[':to'] = $to . 'T23:59:59Z';
}
$whereSql = implode(' AND ', $where);

// --- Total (filtered) -----------------------------------------------------
$countStmt = $pdo->prepare("SELECT COUNT(*) FROM transactions WHERE $whereSql");
$countStmt->execute($params);
$total = (int)$countStmt->fetchColumn();

// --- Page -----------------------------------------------------------------
// Bind LIMIT/OFFSET as ints so SQLite doesn't try to coerce them as strings.
$listStmt = $pdo->prepare(
    "SELECT id, type, asset, amount_minor, fee_minor, description, status, created_at
       FROM transactions
      WHERE $whereSql
      ORDER BY CASE WHEN display_order IS NOT NULL THEN display_order ELSE 999999 END ASC,
               created_at DESC, id DESC
      LIMIT :limit OFFSET :offset"
);
foreach ($params as $k => $v) {
    $listStmt->bindValue($k, $v);
}
$listStmt->bindValue(':limit',  $limit,  PDO::PARAM_INT);
$listStmt->bindValue(':offset', $offset, PDO::PARAM_INT);
$listStmt->execute();
$rows = $listStmt->fetchAll();

// Coerce amount_minor to int — SQLite returns ints fine, but PDO sometimes
// hands them back as strings depending on driver flags. The frontend does
// math on this number, so normalize at the boundary.
foreach ($rows as &$r) {
    $r['amount_minor'] = (int)$r['amount_minor'];
    $r['fee_minor']    = (int)($r['fee_minor'] ?? 0);
}
unset($r);

ciq_json([
    'transactions' => $rows,
    'total'        => $total,
    'limit'        => $limit,
    'offset'       => $offset,
    'has_more'     => ($offset + count($rows)) < $total,
]);
