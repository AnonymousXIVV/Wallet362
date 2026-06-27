<?php
declare(strict_types=1);

/**
 * GET /api/admin/sessions/tracked
 *
 * Super-admin only. Returns all tracked_sessions rows for the caller,
 * with joined display_name / role info.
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

$pdo    = Db::pdo();
$cutoff = time() - 90;

$stmt = $pdo->prepare(
    "SELECT
        ts.id, ts.user_type, ts.tracked_user_id, ts.created_at,
        CASE
            WHEN ts.user_type = 'admin'  THEN a.name
            WHEN ts.user_type = 'client' THEN u.name
        END AS display_name,
        CASE
            WHEN ts.user_type = 'admin'  THEN a.role
            WHEN ts.user_type = 'client' THEN 'client'
        END AS role,
        CASE
            WHEN ts.user_type = 'admin'  THEN a.email
            WHEN ts.user_type = 'client' THEN u.email
        END AS email,
        (
            SELECT MAX(s2.last_seen_at) FROM sessions s2
            WHERE (
                (ts.user_type = 'admin'  AND s2.admin_id = ts.tracked_user_id) OR
                (ts.user_type = 'client' AND s2.user_id  = ts.tracked_user_id)
            )
            AND s2.logged_out_at IS NULL
            AND s2.last_seen_at >= :cutoff
        ) AS last_seen_at_live
    FROM tracked_sessions ts
    LEFT JOIN admins a ON a.id = ts.tracked_user_id AND ts.user_type = 'admin'
    LEFT JOIN users  u ON u.id = ts.tracked_user_id AND ts.user_type = 'client'
    WHERE ts.tracked_by_admin_id = :me
    ORDER BY ts.created_at DESC"
);
$stmt->execute([':me' => $caller['sub'], ':cutoff' => $cutoff]);
$rows = $stmt->fetchAll();

foreach ($rows as &$row) {
    $row['is_online'] = $row['last_seen_at_live'] !== null ? 1 : 0;
}
unset($row);

ciq_json(['tracked' => $rows]);
