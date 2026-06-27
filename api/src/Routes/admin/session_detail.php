<?php
declare(strict_types=1);

/**
 * GET /api/admin/sessions/{id}
 * Super Admin only. Returns full session details + per-user aggregated stats
 * + page visit history for the given session ID.
 */

use CIQ\Db;
use CIQ\Jwt;

$raw   = trim((string)($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
$token = str_starts_with($raw, 'Bearer ') ? substr($raw, 7) : $raw;
if ($token === '') $token = $_COOKIE['ciq_admin_jwt'] ?? '';
try {
    $caller = Jwt::verify($token, Jwt::AUD_ADMIN);
} catch (\Throwable) {
    ciq_error('unauthorized', 'Not signed in.', 401);
}
if (($caller['role'] ?? '') !== 'Super Admin') {
    ciq_error('forbidden', 'Super admin only.', 403);
}

$sessId = (int)($m[1] ?? 0);
if ($sessId <= 0) ciq_error('not_found', 'Session not found.', 404);

$pdo = Db::pdo();

// Fetch the target session.
$stmt = $pdo->prepare("
    SELECT s.*,
        CASE WHEN s.user_type='admin' THEN a.name  ELSE u.name  END AS display_name,
        CASE WHEN s.user_type='admin' THEN a.email ELSE u.email END AS display_email,
        CASE WHEN s.user_type='admin' THEN a.role  ELSE 'client' END AS role,
        CASE WHEN s.logged_out_at IS NULL AND s.last_seen_at >= :co THEN 1 ELSE 0 END AS is_online
    FROM sessions s
    LEFT JOIN admins a ON a.id = s.admin_id
    LEFT JOIN users  u ON u.id = s.user_id
    WHERE s.id = :id
    LIMIT 1
");
$stmt->execute([':id' => $sessId, ':co' => time() - 90]);
$sess = $stmt->fetch();
if (!$sess) ciq_error('not_found', 'Session not found.', 404);

$userType = $sess['user_type'];
$ownerId  = $userType === 'admin' ? $sess['admin_id'] : $sess['user_id'];

// All sessions for this owner (for aggregated stats).
$allSess = $pdo->prepare("
    SELECT id, logged_in_at, last_seen_at, logged_out_at, ip, country, country_code, city, user_agent
    FROM sessions
    WHERE " . ($userType === 'admin' ? 'admin_id' : 'user_id') . " = :oid
    ORDER BY logged_in_at DESC
    LIMIT 200
");
$allSess->execute([':oid' => $ownerId]);
$allRows = $allSess->fetchAll();

// Compute aggregated stats.
$totalSessions = count($allRows);
$totalSec      = 0;
$completedSess = 0;
foreach ($allRows as $r) {
    $end = $r['logged_out_at'] ?? $r['last_seen_at'];
    if ($end && $r['logged_in_at']) {
        $dur = (int)$end - (int)$r['logged_in_at'];
        if ($dur > 0) { $totalSec += $dur; $completedSess++; }
    }
}
$avgDurationSec = $completedSess > 0 ? (int)round($totalSec / $completedSess) : 0;

// Page visits for this session.
$pvStmt = $pdo->prepare("
    SELECT page, entered_at, exited_at, duration_sec
    FROM session_page_visits
    WHERE session_id = :sid
    ORDER BY entered_at ASC
");
$pvStmt->execute([':sid' => $sessId]);
$pageVisits = $pvStmt->fetchAll();

// Top pages across all sessions for this owner.
$topPages = [];
try {
    $idsRow = $pdo->prepare(
        "SELECT id FROM sessions WHERE " . ($userType === 'admin' ? 'admin_id' : 'user_id') . " = :oid"
    );
    $idsRow->execute([':oid' => $ownerId]);
    $ids = array_column($idsRow->fetchAll(), 'id');
    if ($ids) {
        $placeholders = implode(',', array_fill(0, count($ids), '?'));
        $topPageStmt  = $pdo->prepare(
            "SELECT page, COUNT(*) AS visits, AVG(COALESCE(duration_sec,0)) AS avg_dur
             FROM session_page_visits
             WHERE session_id IN ($placeholders)
             GROUP BY page
             ORDER BY visits DESC
             LIMIT 10"
        );
        $topPageStmt->execute($ids);
        $topPages = $topPageStmt->fetchAll();
    }
} catch (\Throwable) {}

// Is this user tracked by the caller?
$isTracked = false;
try {
    $tCheck = $pdo->prepare(
        "SELECT 1 FROM tracked_sessions WHERE tracked_by_admin_id=:me AND user_type=:ut AND tracked_user_id=:uid LIMIT 1"
    );
    $tCheck->execute([':me' => $caller['sub'], ':ut' => $userType, ':uid' => $ownerId]);
    $isTracked = (bool)$tCheck->fetchColumn();
} catch (\Throwable) {}

ciq_json([
    'session'       => $sess,
    'all_sessions'  => $allRows,
    'stats' => [
        'total_sessions'   => $totalSessions,
        'avg_duration_sec' => $avgDurationSec,
        'total_time_sec'   => $totalSec,
        'first_seen'       => $allRows ? end($allRows)['logged_in_at'] : null,
        'last_seen'        => $allRows ? $allRows[0]['last_seen_at'] : null,
    ],
    'page_visits'   => $pageVisits,
    'top_pages'     => $topPages,
    'is_tracked'    => $isTracked,
]);
