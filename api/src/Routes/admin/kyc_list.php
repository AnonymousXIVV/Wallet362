<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/kyc
 *
 * Lists every KYC document a target user has uploaded, plus the user's
 * current kyc_status. The bytes themselves are not returned; the admin UI
 * fetches each doc separately via /api/admin/users/{id}/kyc/{docId}/file.
 *
 * Authorization (silo): Super Admin / Office Manager / Team Leader / Agent.
 * Each scopes per UserAcl::canSee.
 *
 * 200: {
 *   user: { id, name, email, kyc_status },
 *   documents: [{ id, kind, uploaded_at, reviewed_by, reviewed_at, decision }, ...]
 * }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user id is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$pdo  = Db::pdo();
$stmt = $pdo->prepare(
    'SELECT id, kind, uploaded_at, reviewed_by, reviewed_at, decision
       FROM kyc_documents
      WHERE user_id = :uid
      ORDER BY uploaded_at DESC, id DESC'
);
$stmt->execute([':uid' => $userId]);
$docs = $stmt->fetchAll();

ciq_json([
    'user' => [
        'id'             => $user['id'],
        'name'           => $user['name'],
        'email'          => $user['email'],
        'kyc_status'     => $user['kyc_status'],
        'phone'          => $user['phone']          ?? null,
        'kyc_first_name' => $user['kyc_first_name'] ?? null,
        'kyc_last_name'  => $user['kyc_last_name']  ?? null,
        'kyc_dob'        => $user['kyc_dob']        ?? null,
        'kyc_address'    => $user['kyc_address']    ?? null,
        'kyc_city'       => $user['kyc_city']       ?? null,
        'kyc_country'    => $user['kyc_country']    ?? null,
    ],
    'documents' => $docs,
]);
