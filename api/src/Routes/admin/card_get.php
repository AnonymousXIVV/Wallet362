<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/cards
 *
 * Returns the card row for the given user (or null if none exists). Used by
 * the admin Card Management view to refresh a single row after an action
 * without re-loading the entire panel state.
 *
 * Authorization: Super Admin OR Office Manager (within own silo).
 *
 * 200: { card: { id, type, status, issued_at, issued_by, limits, has_pin } | null }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager', 'Team Leader', 'Agent'], true)) {
    ciq_error('forbidden', 'staff access required', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user id is required', 400);

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) ciq_error('not_found', 'user not found', 404);

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, type, status, issued_at, issued_by, limits_json, pin_hash,
            pan, cvv, expiry_month, expiry_year
       FROM cards WHERE user_id = :uid LIMIT 1'
);
$stmt->execute([':uid' => $userId]);
$row = $stmt->fetch();

if (!$row) {
    ciq_json(['card' => null]);
}

$limits = null;
if (!empty($row['limits_json'])) {
    $decoded = json_decode((string)$row['limits_json'], true);
    if (is_array($decoded)) $limits = $decoded;
}

ciq_json(['card' => [
    'id'           => $row['id'],
    'user_id'      => $userId,
    'type'         => $row['type'],
    'status'       => $row['status'],
    'issued_at'    => $row['issued_at'],
    'issued_by'    => $row['issued_by'],
    'limits'       => $limits,
    'has_pin'      => !empty($row['pin_hash']),
    'pan'          => $row['pan'] ?: null,
    'cvv'          => $row['cvv'] ?: null,
    'expiry_month' => $row['expiry_month'] ? (int)$row['expiry_month'] : null,
    'expiry_year'  => $row['expiry_year']  ? (int)$row['expiry_year']  : null,
]]);
