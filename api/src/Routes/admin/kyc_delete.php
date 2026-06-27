<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/users/{id}/kyc
 *
 * Deletes all KYC documents for a user and resets their kyc_status
 * back to 'Not Submitted'. Super Admin and Office Manager only.
 *
 * 200: { ok: true, user_id: "...", documents_deleted: N }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$role   = $actor['role'];

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin or Office Manager may delete KYC records', 403);
}

$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo = Db::pdo();

$countStmt = $pdo->prepare('SELECT COUNT(*) AS c FROM kyc_documents WHERE user_id = :uid');
$countStmt->execute([':uid' => $userId]);
$docCount = (int)($countStmt->fetch()['c'] ?? 0);

$pdo->beginTransaction();
try {
    $pdo->prepare('DELETE FROM kyc_documents WHERE user_id = :uid')
        ->execute([':uid' => $userId]);

    $now = gmdate('Y-m-d\TH:i:s\Z');
    $pdo->prepare(
        "UPDATE users SET kyc_status = 'Not Submitted', updated_at = :ts WHERE id = :id"
    )->execute([':ts' => $now, ':id' => $userId]);

    AuditLog::record([
        'action'          => 'admin.kyc_delete',
        'actor_admin_id'  => $actor['id'],
        'actor_role'      => $role,
        'target_user_id'  => $userId,
        'before'          => [
            'kyc_status'       => $user['kyc_status'],
            'documents_deleted' => $docCount,
        ],
        'after'           => ['kyc_status' => 'Not Submitted'],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true, 'user_id' => $userId, 'documents_deleted' => $docCount]);
