<?php
declare(strict_types=1);

/**
 * POST /api/heartbeat
 *
 * No CSRF required (uses Authorization header, not cookie).
 * Accepts either an admin or client JWT.
 *
 * Updates last_seen_at for the session identified by the JWT's jti claim.
 * If the session was "offline" (last_seen_at > 90 s ago) this is treated as
 * a fresh "came online" event and any SA tracking this user gets notified.
 */

use CIQ\Db;
use CIQ\GeoIp;
use CIQ\Jwt;

// Extract token from Authorization header or respective cookie.
$raw = trim((string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
if (str_starts_with($raw, 'Bearer ')) {
    $token = substr($raw, 7);
} else {
    $token = $_COOKIE['ciq_admin_jwt'] ?? ($_COOKIE['ciq_jwt'] ?? '');
}

if ($token === '') {
    http_response_code(204);
    exit;
}

// Try admin audience first, then client.
$payload  = null;
$audience = null;
foreach ([Jwt::AUD_ADMIN, Jwt::AUD_CLIENT] as $aud) {
    try {
        $payload  = Jwt::verify($token, $aud);
        $audience = $aud;
        break;
    } catch (\Throwable) {}
}

if ($payload === null) {
    http_response_code(204); // silently ignore expired/invalid tokens
    exit;
}

$jti        = (string)($payload['jti'] ?? '');
$sessionKey = hash('sha256', $jti);
$now        = time();
$cutoff     = $now - 90;

$pdo = Db::pdo();

try {
    // Fetch current session to detect "came online" event.
    $sess = $pdo->prepare(
        "SELECT id, user_type, user_id, admin_id, last_seen_at
           FROM sessions
          WHERE session_key = :key
          LIMIT 1"
    );
    $sess->execute([':key' => $sessionKey]);
    $session = $sess->fetch();

    if (!$session) {
        // Session row doesn't exist yet (e.g., admin logged in before migration 0029).
        // Create it now so this user appears in the sessions panel going forward.
        $isAdmin   = ($audience === Jwt::AUD_ADMIN);
        $userType  = $isAdmin ? 'admin' : 'client';
        $userId    = (int)($payload['sub'] ?? 0);
        if ($userId > 0) {
            $ip  = trim(explode(',', $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1')[0]);
            $ua  = substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 512);
            try {
                $geo = GeoIp::lookup($ip);
            } catch (\Throwable) {
                $geo = ['country' => '', 'country_code' => '', 'city' => '', 'region' => '', 'lat' => 0.0, 'lon' => 0.0];
            }
            $pdo->prepare(
                "INSERT OR IGNORE INTO sessions
                    (user_type, " . ($isAdmin ? 'admin_id' : 'user_id') . ", session_key,
                     ip, user_agent, country, country_code, city, region, lat, lon,
                     logged_in_at, last_seen_at)
                 VALUES (:ut, :uid, :key, :ip, :ua, :co, :cc, :ci, :re, :lat, :lon, :ts, :ts)"
            )->execute([
                ':ut'  => $userType, ':uid' => $userId, ':key' => $sessionKey,
                ':ip'  => $ip,       ':ua'  => $ua,
                ':co'  => $geo['country'],      ':cc' => $geo['country_code'],
                ':ci'  => $geo['city'],         ':re' => $geo['region'],
                ':lat' => $geo['lat'],           ':lon' => $geo['lon'],
                ':ts'  => $now,
            ]);
        }
        http_response_code(204);
        exit;
    }

    $wasOffline = ($session['last_seen_at'] < $cutoff);

    // Parse optional page from request body.
    $body = [];
    try { $body = json_decode(file_get_contents('php://input'), true) ?? []; } catch (\Throwable) {}
    $page = isset($body['page']) ? substr((string)$body['page'], 0, 512) : null;

    // Update last_seen_at (and current_page if provided).
    if ($page !== null) {
        $pdo->prepare("UPDATE sessions SET last_seen_at=:t, current_page=:pg WHERE session_key=:key")
            ->execute([':t' => $now, ':pg' => $page, ':key' => $sessionKey]);
    } else {
        $pdo->prepare("UPDATE sessions SET last_seen_at=:t WHERE session_key=:key")
            ->execute([':t' => $now, ':key' => $sessionKey]);
    }

    // Log page visit: close any open visit and open a new one.
    if ($page !== null && $session['id']) {
        try {
            // Close the previous open visit for this session if page changed.
            $openVisit = $pdo->prepare(
                "SELECT id, page, entered_at FROM session_page_visits
                  WHERE session_id=:sid AND exited_at IS NULL ORDER BY entered_at DESC LIMIT 1"
            );
            $openVisit->execute([':sid' => $session['id']]);
            $open = $openVisit->fetch();
            if ($open && $open['page'] !== $page) {
                $dur = $now - (int)$open['entered_at'];
                $pdo->prepare(
                    "UPDATE session_page_visits SET exited_at=:e, duration_sec=:d WHERE id=:id"
                )->execute([':e' => $now, ':d' => $dur, ':id' => $open['id']]);
                // Open new visit for new page.
                $pdo->prepare(
                    "INSERT INTO session_page_visits (session_id, page, entered_at) VALUES (:sid,:pg,:t)"
                )->execute([':sid' => $session['id'], ':pg' => $page, ':t' => $now]);
            } elseif (!$open) {
                // No open visit at all — start one.
                $pdo->prepare(
                    "INSERT INTO session_page_visits (session_id, page, entered_at) VALUES (:sid,:pg,:t)"
                )->execute([':sid' => $session['id'], ':pg' => $page, ':t' => $now]);
            }
        } catch (\Throwable) {}
    }

    // Notify tracking admins on fresh "came online".
    if ($wasOffline) {
        $userType = $session['user_type'];
        $trackedId = $userType === 'admin' ? (int)$session['admin_id'] : (int)$session['user_id'];

        // Resolve display name.
        $nameRow = null;
        if ($userType === 'admin') {
            $nr = $pdo->prepare("SELECT name, role FROM admins WHERE id = :id LIMIT 1");
            $nr->execute([':id' => $trackedId]);
            $nameRow = $nr->fetch();
        } else {
            $nr = $pdo->prepare("SELECT name FROM users WHERE id = :id LIMIT 1");
            $nr->execute([':id' => $trackedId]);
            $nameRow = $nr->fetch();
        }
        $displayName = $nameRow ? $nameRow['name'] : 'Unknown';
        $roleLabel   = $userType === 'admin' ? ucwords(str_replace('_', ' ', $nameRow['role'] ?? '')) : 'Client';

        // Find all admins tracking this user.
        $trackers = $pdo->prepare(
            "SELECT tracked_by_admin_id FROM tracked_sessions
              WHERE user_type = :ut AND tracked_user_id = :uid"
        );
        $trackers->execute([':ut' => $userType, ':uid' => $trackedId]);

        foreach ($trackers->fetchAll() as $tracker) {
            $notifId = bin2hex(random_bytes(8));
            $pdo->prepare(
                "INSERT INTO admin_notifications
                    (id, admin_id, kind, title, body, link_user_id, link_kind, created_at)
                 VALUES (:id, :aid, 'user_online', :title, :body, :luid, :lk, :ts)"
            )->execute([
                ':id'   => $notifId,
                ':aid'  => $tracker['tracked_by_admin_id'],
                ':title'=> "🟢 $displayName is online",
                ':body' => "$roleLabel just came online.",
                ':luid' => $userType === 'client' ? $trackedId : null,
                ':lk'   => $userType === 'client' ? 'user' : null,
                ':ts'   => gmdate('Y-m-d\TH:i:s\Z'),
            ]);
        }
    }
} catch (\Throwable) {
    // Heartbeats must never error out visibly.
}

http_response_code(204);
