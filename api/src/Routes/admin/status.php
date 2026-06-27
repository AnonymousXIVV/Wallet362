<?php
declare(strict_types=1);

/**
 * GET /api/admin/status
 *
 * Super-admin only. Returns:
 *   - db_ms:         integer — how long a SELECT 1 took in milliseconds
 *   - online_total:  integer — sessions active in last 90 seconds
 *   - online_staff:  integer — admin sessions active in last 90 s
 *   - online_clients:integer — client sessions active in last 90 s
 *   - visitor_today: integer — unique IPs from visitor_log today
 */

use CIQ\Db;
use CIQ\Jwt;

$raw   = trim((string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
$token = str_starts_with($raw, 'Bearer ') ? substr($raw, 7) : $raw;
if ($token === '') $token = $_COOKIE['ciq_admin_jwt'] ?? '';
try {
    $payload = Jwt::verify($token, Jwt::AUD_ADMIN);
} catch (\Throwable) {
    ciq_error('unauthorized', 'Not signed in.', 401);
}
if (($payload['role'] ?? '') !== 'Super Admin') {
    ciq_error('forbidden', 'Super admin only.', 403);
}

$pdo = Db::pdo();

// Measure DB response time.
$t0 = microtime(true);
$pdo->query('SELECT 1')->fetch();
$dbMs = (int)round((microtime(true) - $t0) * 1000);

$cutoff = time() - 90;

$onlineTotal   = 0;
$onlineStaff   = 0;
$onlineClients = 0;
$visitorToday  = 0;

try {
    $row = $pdo->prepare(
        "SELECT
           COUNT(*) AS total,
           SUM(CASE WHEN user_type='admin'  THEN 1 ELSE 0 END) AS staff,
           SUM(CASE WHEN user_type='client' THEN 1 ELSE 0 END) AS clients
         FROM sessions
        WHERE logged_out_at IS NULL
          AND last_seen_at  >= :cutoff"
    );
    $row->execute([':cutoff' => $cutoff]);
    $counts = $row->fetch();
    $onlineTotal   = (int)($counts['total']   ?? 0);
    $onlineStaff   = (int)($counts['staff']   ?? 0);
    $onlineClients = (int)($counts['clients'] ?? 0);
} catch (\Throwable) {}

try {
    $todayStart = mktime(0, 0, 0);
    $r = $pdo->prepare(
        "SELECT COUNT(DISTINCT ip) AS c FROM visitor_log WHERE visited_at >= :ts"
    );
    $r->execute([':ts' => $todayStart]);
    $visitorToday = (int)($r->fetch()['c'] ?? 0);
} catch (\Throwable) {}

ciq_json([
    'db_ms'          => $dbMs,
    'online_total'   => $onlineTotal,
    'online_staff'   => $onlineStaff,
    'online_clients' => $onlineClients,
    'visitor_today'  => $visitorToday,
]);
