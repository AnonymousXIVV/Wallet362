<?php
declare(strict_types=1);

/**
 * GET /api/admin/visitors
 *
 * Super-admin only. Returns paginated visitor log.
 * Query params: page (default 1), limit (max 100)
 */

use CIQ\Db;
use CIQ\Jwt;

$raw   = trim((string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
$token = str_starts_with($raw, 'Bearer ') ? substr($raw, 7) : $raw;
if ($token === '') $token = $_COOKIE['ciq_admin_jwt'] ?? '';
try {
    Jwt::verify($token, Jwt::AUD_ADMIN);
} catch (\Throwable) {
    ciq_error('unauthorized', 'Not signed in.', 401);
}

$pdo   = Db::pdo();
$page  = max(1, (int)($_GET['page'] ?? 1));
$limit = min(100, max(10, (int)($_GET['limit'] ?? 50)));
$off   = ($page - 1) * $limit;

$rows = $pdo->prepare(
    "SELECT id, ip, user_agent, country, country_code, city, region, path, referrer, visited_at
       FROM visitor_log
      ORDER BY visited_at DESC
      LIMIT :lim OFFSET :off"
);
$rows->execute([':lim' => $limit, ':off' => $off]);
$visitors = $rows->fetchAll();

$total = (int)($pdo->query("SELECT COUNT(*) AS c FROM visitor_log")->fetch()['c'] ?? 0);

ciq_json([
    'visitors'    => $visitors,
    'total'       => $total,
    'page'        => $page,
    'per_page'    => $limit,
    'total_pages' => (int)ceil($total / $limit),
]);
