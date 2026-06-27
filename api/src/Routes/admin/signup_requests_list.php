<?php
declare(strict_types=1);

/**
 * GET /api/admin/signup-requests?status=pending
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admins may view signup requests', 403);
}

$status = trim((string)($_GET['status'] ?? ''));
$pdo = Db::pdo();

$sql = 'SELECT id, name, email, phone, country, status,
               rejection_code, rejection_message,
               user_id, reviewed_by, reviewed_at, created_at, updated_at
          FROM signup_requests';
$params = [];
if ($status !== '') {
    $sql .= ' WHERE status = :st';
    $params[':st'] = $status;
}
$sql .= ' ORDER BY created_at DESC LIMIT 200';

$st = $pdo->prepare($sql);
$st->execute($params);
$rows = $st->fetchAll();

$items = array_map(static function (array $r): array {
    return [
        'id'                => $r['id'],
        'name'              => $r['name'],
        'email'             => $r['email'],
        'phone'             => $r['phone'],
        'country'           => $r['country'],
        'status'            => $r['status'],
        'rejectionCode'     => $r['rejection_code'],
        'rejectionMessage'  => $r['rejection_message'],
        'userId'            => $r['user_id'],
        'reviewedAt'        => $r['reviewed_at'],
        'createdAt'         => $r['created_at'],
        'hasVerificationCode' => $r['status'] === 'approved',
    ];
}, $rows);

ciq_json(['items' => $items, 'total' => count($items)]);
