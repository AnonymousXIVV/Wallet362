<?php
declare(strict_types=1);

/**
 * GET /api/admin/deposit-requests
 *
 * Lists client deposit requests. Super Admin only.
 * Optional query params:
 *   status   string  filter by status (Pending, Approved, Rejected)
 *   limit    int     max rows (default 50, max 100)
 *   offset   int     pagination offset (default 0)
 *
 * 200: { deposit_requests: [...], total: int, limit: int, offset: int }
 * 403: non-SA caller
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admins may view deposit requests', 403);
}

$status = trim((string)($_GET['status'] ?? ''));
$limit  = max(1, min(100, (int)($_GET['limit']  ?? 50)));
$offset = max(0, (int)($_GET['offset'] ?? 0));

$whereStatus = ($status !== '') ? 'AND dr.status = :status' : '';

$pdo = Db::pdo();

$stmt = $pdo->prepare(
    "SELECT dr.*,
            u.name  AS user_name,
            u.email AS user_email,
            a.name  AS decided_by_name
       FROM deposit_requests dr
       JOIN users  u ON u.id = dr.user_id
       LEFT JOIN admins a ON a.id = dr.decided_by
      WHERE 1=1 {$whereStatus}
      ORDER BY dr.created_at DESC
      LIMIT :lim OFFSET :off"
);
$params = [':lim' => $limit, ':off' => $offset];
if ($status !== '') $params[':status'] = $status;
$stmt->execute($params);
$rows = $stmt->fetchAll();

$cntStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM deposit_requests dr WHERE 1=1 {$whereStatus}"
);
$cntParams = ($status !== '') ? [':status' => $status] : [];
$cntStmt->execute($cntParams);
$total = (int)$cntStmt->fetchColumn();

$items = array_map(static function (array $r): array {
    return [
        'id'              => $r['id'],
        'userId'          => $r['user_id'],
        'userName'        => $r['user_name'],
        'userEmail'       => $r['user_email'],
        'asset'           => $r['asset'],
        'amountDisplay'   => (float)$r['amount_display'],
        'address'         => $r['address'],
        'network'         => $r['network'],
        'status'          => $r['status'],
        'txId'            => $r['tx_id'],
        'rejectionReason' => $r['rejection_reason'],
        'rejectionCode'   => $r['rejection_code'],
        'decidedBy'       => $r['decided_by'],
        'decidedByName'   => $r['decided_by_name'],
        'decidedAt'       => $r['decided_at'],
        'createdAt'       => $r['created_at'],
        'updatedAt'       => $r['updated_at'],
    ];
}, $rows);

ciq_json([
    'deposit_requests' => $items,
    'total'            => $total,
    'limit'            => $limit,
    'offset'           => $offset,
]);
