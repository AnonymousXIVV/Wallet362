<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/unblock
 *
 * Restores a Blocked or Suspended client's status to 'Active'.
 * This is an explicit reactivation — the new status is always 'Active'
 * regardless of what it was before (no "restore previous state" logic).
 *
 * Authorization (ARCHITECTURE.md §7 + §9.4):
 *   Super Admin only — "Reverse Block / Revoke" row in the auth matrix is ✓
 *   for SA and — for all other roles. The frontend hides the button for
 *   non-SA, but PHP is the authoritative check.
 *   Office Manager  — 403
 *   Team Leader     — 403
 *   Agent           — 403
 *
 * URL segment:  {id} — target user ULID, placed into $_GET['user_id'] by the
 *               front controller.
 *
 * Request body (JSON, all optional):
 *   note  string  Free-form note stored in the audit log only.
 *
 * 200: { user: { id, name, email, status, updated_at } }
 * 400: malformed body
 * 403: caller is not Super Admin
 * 404: user not found
 * 409: user is already Active (nothing to unblock)
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

// --- Auth + role gate: Super Admin only ------------------------------------
$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may unblock users', 403);
}

// --- Target user -----------------------------------------------------------
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare(
    'SELECT id, name, email, status FROM users WHERE id = :id LIMIT 1'
);
$userStmt->execute([':id' => $userId]);
$targetUser = $userStmt->fetch();

if (!$targetUser) {
    ciq_error('not_found', 'user not found', 404);
}

// --- Idempotency guard -----------------------------------------------------
// No silo check — SA sees all users, and only SA reaches this point.
if ($targetUser['status'] === 'Active') {
    ciq_error('already_active', 'user is already Active', 409);
}

// --- Optional note from body -----------------------------------------------
$body = ciq_json_body();
$note = isset($body['note']) ? trim((string)$body['note']) : null;
if ($note === '') {
    $note = null;
}

// --- Atomic write ----------------------------------------------------------
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        "UPDATE users SET status = 'Active', updated_at = :now WHERE id = :id"
    )->execute([':now' => $now, ':id' => $userId]);

    AuditLog::record([
        'action'         => 'admin.user_unblock',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'target_user_id' => $userId,
        'before'         => ['status' => $targetUser['status']],
        'after'          => array_filter([
            'status' => 'Active',
            'note'   => $note,
        ]),
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'user' => [
        'id'         => $userId,
        'name'       => $targetUser['name'],
        'email'      => $targetUser['email'],
        'status'     => 'Active',
        'updated_at' => $now,
    ],
]);
