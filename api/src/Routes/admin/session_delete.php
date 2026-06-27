<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/sessions/{id}
 * Super Admin only. Permanently removes a session row (and its page visits).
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
$pdo->prepare("DELETE FROM session_page_visits WHERE session_id = :id")->execute([':id' => $sessId]);
$del = $pdo->prepare("DELETE FROM sessions WHERE id = :id");
$del->execute([':id' => $sessId]);

if ($del->rowCount() === 0) ciq_error('not_found', 'Session not found.', 404);

ciq_json(['ok' => true]);
