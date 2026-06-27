<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/kyc/reject
 *
 * Rejects a user's KYC submission, setting users.kyc_status = 'Failed'.
 * Simultaneously stamps every pending kyc_documents row for this user with
 * reviewed_by / reviewed_at / decision = 'Failed'.
 *
 * Authorization (ARCHITECTURE.md §7):
 *   Super Admin  — any user in the system
 *   Office Mgr   — only users whose assigned agent belongs to the OM's office
 *   Team Leader  — 403
 *   Agent        — 403
 *
 * URL segment:  {id} — target user ULID, placed into $_GET['user_id'] by the
 *               front controller.
 *
 * Request body (JSON, all optional):
 *   reason  string  Rejection reason recorded in the audit log; surfaceable
 *                   to the client in a future "why was I rejected?" feature.
 *                   Not stored on the user row — purely for the audit trail.
 *
 * 200: {
 *   user: { id, name, email, kyc_status, updated_at }
 * }
 * 400: malformed body
 * 403: caller role not permitted, or target outside OM silo
 * 404: user not found
 * 409: kyc_status is already 'Failed'
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

// --- Auth + role gate ------------------------------------------------------
$actor    = AuthGuard::requireAdmin();
$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may review KYC', 403);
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
    'SELECT id, name, email, kyc_status, agent_id, updated_at
       FROM users
      WHERE id = :id
      LIMIT 1'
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
if ($targetUser['kyc_status'] === 'Failed') {
    ciq_error('already_failed', 'KYC is already Failed for this user', 409);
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
    // 1. Update the user's KYC status.
    $pdo->prepare(
        "UPDATE users
            SET kyc_status = 'Failed',
                updated_at  = :now
          WHERE id = :id"
    )->execute([':now' => $now, ':id' => $userId]);

    // 2. Stamp every unreviewed document row for this user.
    $pdo->prepare(
        "UPDATE kyc_documents
            SET reviewed_by  = :admin_id,
                reviewed_at  = :now,
                decision     = 'Failed'
          WHERE user_id    = :user_id
            AND reviewed_at IS NULL"
    )->execute([
        ':admin_id' => $actor['id'],
        ':now'      => $now,
        ':user_id'  => $userId,
    ]);

    // 3. Audit entry — include reason if provided so it can be surfaced later.
    AuditLog::record([
        'action'         => 'admin.kyc_reject',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'target_user_id' => $userId,
        'before'         => ['kyc_status' => $targetUser['kyc_status']],
        'after'          => array_filter([
            'kyc_status' => 'Failed',
            'reason'     => $reason,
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
        'kyc_status' => 'Failed',
        'updated_at' => $now,
    ],
]);
