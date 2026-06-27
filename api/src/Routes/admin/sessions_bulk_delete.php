<?php
declare(strict_types=1);

/**
 * POST /api/admin/sessions/bulk-delete
 * Super Admin only. Permanently removes multiple session rows.
 * Body: { "ids": [1, 2, 3] }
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

$body = ciq_json_body();
$ids  = array_values(array_filter(array_map('intval', (array)($body['ids'] ?? [])), fn($v) => $v > 0));

if (empty($ids)) ciq_error('bad_request', 'No IDs provided.', 400);
if (count($ids) > 500) ciq_error('bad_request', 'Too many IDs (max 500).', 400);

$pdo = Db::pdo();
$ph  = implode(',', array_fill(0, count($ids), '?'));
$pdo->prepare("DELETE FROM session_page_visits WHERE session_id IN ($ph)")->execute($ids);
$del = $pdo->prepare("DELETE FROM sessions WHERE id IN ($ph)");
$del->execute($ids);

ciq_json(['ok' => true, 'deleted' => $del->rowCount()]);
