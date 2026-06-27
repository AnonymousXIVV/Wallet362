<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/users/{id}/profile-history/{entry_id}  — delete a single entry
 * DELETE /api/admin/users/{id}/profile-history             — clear all profile history
 *
 * Profile history = audit_log entries targeting this user (admin actions
 * + client self-service profile changes). Super Admin only.
 *
 * 200: { deleted: true, entry_id: "..." }  or  { cleared: true, count: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may delete profile history', 403);
}

$userId  = trim((string)($_GET['user_id']  ?? ''));
$entryId = trim((string)($_GET['entry_id'] ?? ''));

if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare('SELECT id FROM users WHERE id = :id LIMIT 1');
$userStmt->execute([':id' => $userId]);
if (!$userStmt->fetch()) {
    ciq_error('not_found', 'user not found', 404);
}

$clientActions = [
    'client.profile_update',
    'client.email_change',
    'client.password_change',
    'client.avatar_upload',
    'client.kyc_submit',
];
$placeholders = implode(',', array_fill(0, count($clientActions), '?'));

if ($entryId !== '') {
    // Single entry — verify it belongs to this user's profile history.
    $check = $pdo->prepare(
        "SELECT id FROM audit_log
          WHERE id = ?
            AND target_user_id = ?
            AND (actor_admin_id IS NOT NULL OR action IN ($placeholders))
          LIMIT 1"
    );
    $check->execute(array_merge([$entryId, $userId], $clientActions));
    if (!$check->fetch()) {
        ciq_error('not_found', 'profile history entry not found', 404);
    }
    $pdo->prepare('DELETE FROM audit_log WHERE id = ?')
        ->execute([$entryId]);
    ciq_json(['deleted' => true, 'entry_id' => $entryId]);
}

// Clear all profile history for this user.
$countStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM audit_log
      WHERE target_user_id = ?
        AND (actor_admin_id IS NOT NULL OR action IN ($placeholders))"
);
$countStmt->execute(array_merge([$userId], $clientActions));
$count = (int)$countStmt->fetchColumn();

$deleteStmt = $pdo->prepare(
    "DELETE FROM audit_log
      WHERE target_user_id = ?
        AND (actor_admin_id IS NOT NULL OR action IN ($placeholders))"
);
$deleteStmt->execute(array_merge([$userId], $clientActions));

ciq_json(['cleared' => true, 'count' => $count]);
