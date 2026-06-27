<?php
declare(strict_types=1);

/**
 * GET /api/client/kyc
 *
 * Returns this user's KYC overview: current status + every document they've
 * uploaded with its review state. The bytes themselves are not returned;
 * only metadata. (Clients never need to download their own docs through the
 * API — the upload form is one-way.)
 *
 * 200: {
 *   kyc_status: 'Not Submitted'|'Under Review'|'Failed'|'Approved',
 *   documents: [
 *     { id, kind, uploaded_at, reviewed_at, decision }, ...
 *   ]
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

$stmt = $pdo->prepare(
    'SELECT id, kind, uploaded_at, reviewed_at, decision
       FROM kyc_documents
      WHERE user_id = :uid
      ORDER BY uploaded_at DESC, id DESC'
);
$stmt->execute([':uid' => $user['id']]);
$docs = $stmt->fetchAll();

ciq_json([
    'kyc_status'  => $user['kyc_status'],
    'documents'   => $docs,
    'kyc_profile' => [
        'first_name' => $user['kyc_first_name'] ?? null,
        'last_name'  => $user['kyc_last_name']  ?? null,
        'dob'        => $user['kyc_dob']         ?? null,
        'address'    => $user['kyc_address']     ?? null,
        'city'       => $user['kyc_city']        ?? null,
        'country'    => $user['kyc_country']     ?? null,
        'phone'      => $user['phone']            ?? null,
    ],
]);
