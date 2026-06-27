<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/block
 *
 * Sets a client's status to 'Blocked', immediately locking them out of the
 * system. Because AuthGuard::requireClient() re-fetches the user row from the
 * DB on every authenticated request, the block takes effect on the user's
 * very next API call — no token revocation step needed.
 *
 * Authorization (ARCHITECTURE.md §7 + §9.4):
 *   Super Admin  — any user in the system
 *   Office Mgr   — only users whose assigned agent belongs to the OM's office
 *   Team Leader  — 403
 *   Agent        — 403
 *
 * URL segment:  {id} — target user ULID, placed into $_GET['user_id'] by the
 *               front controller.
 *
 * Request body (JSON, all optional):
 *   reason  string  Free-form reason stored in the audit log only.
 *
 * 200: { user: { id, name, email, status, updated_at } }
 * 400: malformed body
 * 403: caller role not permitted, or target outside OM silo
 * 404: user not found
 * 409: user is already Blocked
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

// --- Auth + role gate ------------------------------------------------------
$actor    = AuthGuard::requireAdmin();
$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may block users', 403);
}
if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

// --- Target user -----------------------------------------------------------
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$pdo = Db::pdo();

$userStmt = $pdo->prepare(
    'SELECT id, name, email, status, agent_id FROM users WHERE id = :id LIMIT 1'
);
$userStmt->execute([':id' => $userId]);
$targetUser = $userStmt->fetch();

if (!$targetUser) {
    ciq_error('not_found', 'user not found', 404);
}

// --- OM silo check ---------------------------------------------------------
if ($role === 'Office Manager') {
    $agentId = $targetUser['agent_id'];
    if ($agentId === null) {
        ciq_error('forbidden', 'user is not assigned to any agent in your office', 403);
    }
    $siloStmt = $pdo->prepare(
        'SELECT 1 FROM admins WHERE id = :agent_id AND office_id = :office_id LIMIT 1'
    );
    $siloStmt->execute([':agent_id' => $agentId, ':office_id' => $officeId]);
    if (!$siloStmt->fetch()) {
        ciq_error('forbidden', 'user is not in your office', 403);
    }
}

// --- Idempotency guard -----------------------------------------------------
if ($targetUser['status'] === 'Blocked') {
    ciq_error('already_blocked', 'user is already Blocked', 409);
}

// --- Optional reason from body ---------------------------------------------
$body   = ciq_json_body();
$reason = isset($body['reason']) ? trim((string)$body['reason']) : null;
if ($reason === '') {
    $reason = null;
}

// --- Atomic write ----------------------------------------------------------
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        "UPDATE users SET status = 'Blocked', updated_at = :now WHERE id = :id"
    )->execute([':now' => $now, ':id' => $userId]);

    AuditLog::record([
        'action'         => 'admin.user_block',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'target_user_id' => $userId,
        'before'         => ['status' => $targetUser['status']],
        'after'          => array_filter([
            'status' => 'Blocked',
            'reason' => $reason,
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
        'status'     => 'Blocked',
        'updated_at' => $now,
    ],
]);
