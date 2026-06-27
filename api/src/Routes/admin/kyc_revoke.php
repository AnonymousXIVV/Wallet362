<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/kyc/revoke
 *
 * Revokes a previously-approved KYC, resetting the user's kyc_status back to
 * 'Not Submitted'. Documents are NOT deleted — they remain in kyc_documents
 * for audit purposes. The user must re-submit new documentation.
 *
 * Authorization:
 *   Super Admin  — any user
 *   Office Mgr   — only users whose assigned agent is in the OM's office
 *   Team Leader  — 403
 *   Agent        — 403
 *
 * Request body (JSON, all optional):
 *   reason  string  Free-form reason recorded in the audit log.
 *
 * 200: { user: { id, name, email, kyc_status, updated_at } }
 * 400: malformed body
 * 403: caller role not permitted / outside OM silo
 * 404: user not found
 * 409: kyc_status is already 'Not Submitted' (nothing to revoke)
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

// --- Auth + role gate -----------------------------------------------------
$actor    = AuthGuard::requireAdmin();
$role     = $actor['role'];
$officeId = $actor['office_id'] ?? null;

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may revoke KYC', 403);
}
if ($role === 'Office Manager' && $officeId === null) {
    ciq_error('forbidden', 'Office Manager account has no office assigned', 403);
}

// --- Target user ----------------------------------------------------------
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

// --- OM silo check --------------------------------------------------------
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

// --- Idempotency guard ---------------------------------------------------
if ($targetUser['kyc_status'] === 'Not Submitted') {
    ciq_error('already_not_submitted', 'KYC is already Not Submitted — nothing to revoke', 409);
}

// --- Optional reason from body -------------------------------------------
$body   = ciq_json_body();
$reason = isset($body['reason']) ? trim((string)$body['reason']) : null;
if ($reason === '') {
    $reason = null;
}

// --- Atomic write ---------------------------------------------------------
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Reset the user's KYC status.
    $pdo->prepare(
        "UPDATE users
            SET kyc_status = 'Not Submitted',
                updated_at  = :now
          WHERE id = :id"
    )->execute([':now' => $now, ':id' => $userId]);

    // Audit entry.
    AuditLog::record([
        'action'         => 'admin.kyc_revoke',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'target_user_id' => $userId,
        'before'         => ['kyc_status' => $targetUser['kyc_status']],
        'after'          => array_filter([
            'kyc_status' => 'Not Submitted',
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
        'kyc_status' => 'Not Submitted',
        'updated_at' => $now,
    ],
]);
