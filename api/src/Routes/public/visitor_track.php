<?php
declare(strict_types=1);

/**
 * POST /api/visitor
 *
 * No auth required. Records an anonymous site visit and notifies all
 * super admins via the admin_notifications feed.
 *
 * Rate-limited: one notification per unique IP per 30 minutes.
 * Body: { path: string, referrer: string }
 */

use CIQ\Db;
use CIQ\GeoIp;

$ip        = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
$ip        = trim(explode(',', $ip)[0]);
$ua        = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512);
$body      = ciq_json_body();
$path      = substr((string)($body['path']     ?? '/'), 0, 512);
$referrer  = substr((string)($body['referrer'] ?? ''),  0, 512);

$pdo = Db::pdo();

// Rate limit: skip DB insert + notification if this IP visited in last 30 min.
$windowStart = time() - 1800;
try {
    $recent = $pdo->prepare(
        "SELECT COUNT(*) AS c FROM visitor_log WHERE ip = :ip AND visited_at >= :ts"
    );
    $recent->execute([':ip' => $ip, ':ts' => $windowStart]);
    $isRepeat = (int)($recent->fetch()['c'] ?? 0) > 0;
} catch (\Throwable) {
    $isRepeat = false;
}

// Use GeoIP only when the result is already cached — avoids blocking a PHP
// worker for up to 3 s on cache-cold requests, which would starve concurrent
// API calls (e.g. deposit-address lookups) while all workers are busy.
$_geoDir  = CIQ_STORAGE . '/cache/geoip';
$_geoFile = $_geoDir . '/' . md5($ip) . '.json';
$_geoCached = is_file($_geoFile) && (time() - filemtime($_geoFile)) < 86400;
$geo = $_geoCached ? GeoIp::lookup($ip) : GeoIp::empty();

try {
    $pdo->prepare(
        "INSERT INTO visitor_log (ip, user_agent, country, country_code, city, region, path, referrer, visited_at)
         VALUES (:ip, :ua, :co, :cc, :ci, :re, :pa, :rf, :ts)"
    )->execute([
        ':ip' => $ip, ':ua' => $ua,
        ':co' => $geo['country'],    ':cc' => $geo['country_code'],
        ':ci' => $geo['city'],       ':re' => $geo['region'],
        ':pa' => $path,              ':rf' => $referrer,
        ':ts' => time(),
    ]);
} catch (\Throwable) {}

// Notify super admins once per 30-min window per IP.
if (!$isRepeat) {
    try {
        $superAdmins = $pdo->query(
            "SELECT id FROM admins WHERE role = 'super_admin' AND status = 'Active'"
        )->fetchAll();

        $location = trim($geo['city'] . ', ' . $geo['country'], ', ');
        if ($location === '') $location = $ip;

        $flagStr = $geo['country_code'] ? " [{$geo['country_code']}]" : '';
        $title   = "👁 New visitor from {$location}";
        $bodyTxt = trim(
            ($path && $path !== '/' ? "Page: $path" : 'Home page') .
            ($referrer ? " · Referrer: $referrer" : '') .
            $flagStr
        );

        foreach ($superAdmins as $sa) {
            $pdo->prepare(
                "INSERT INTO admin_notifications
                    (id, admin_id, kind, title, body, link_kind, created_at)
                 VALUES (:id, :aid, 'visitor', :title, :body, 'visitor', :ts)"
            )->execute([
                ':id'    => bin2hex(random_bytes(8)),
                ':aid'   => $sa['id'],
                ':title' => $title,
                ':body'  => $bodyTxt,
                ':ts'    => gmdate('Y-m-d\TH:i:s\Z'),
            ]);
        }
    } catch (\Throwable) {}
}

http_response_code(204);
