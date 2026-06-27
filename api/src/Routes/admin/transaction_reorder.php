<?php
declare(strict_types=1);

/**
 * POST /api/admin/transactions/reorder
 *
 * Set the display_order for every transaction belonging to a client.
 * The caller sends an ordered array of transaction IDs; this endpoint
 * assigns display_order = 0, 1, 2, … in that sequence.
 *
 * Request body (JSON):
 *   user_id   string   required  — client whose ledger is being reordered
 *   order     string[] required  — full ordered list of transaction IDs
 *
 * 200: { reordered: <count> }
 * 400: missing / invalid body
 * 403: caller role not allowed, or user outside caller's silo
 * 404: user not found
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor   = AuthGuard::requireAdmin();
$actorId = $actor['id'];
$role    = $actor['role'];

if (!in_array($role, ['Super Admin', 'Office Manager'], true)) {
    ciq_error('forbidden', 'only Super Admin and Office Manager may reorder transactions', 403);
}

$body   = ciq_json_body();
$userId = trim((string)($body['user_id'] ?? ''));
if ($userId === '') ciq_error('bad_request', 'user_id is required', 400);

$order = $body['order'] ?? null;
if (!is_array($order) || count($order) === 0) {
    ciq_error('bad_request', 'order must be a non-empty array of transaction IDs', 400);
}

$owner = UserAcl::fetchVisibleUser($actor, $userId);
if (!$owner) ciq_error('not_found', 'user not found or outside your silo', 404);

$pdo = Db::pdo();

$pdo->beginTransaction();
try {
    $stmt = $pdo->prepare(
        'UPDATE transactions
            SET display_order = :pos
          WHERE id = :id AND user_id = :uid'
    );
    $reordered = 0;
    foreach (array_values($order) as $pos => $txId) {
        $txId = trim((string)$txId);
        if ($txId === '') continue;
        $stmt->execute([':pos' => $pos, ':id' => $txId, ':uid' => $userId]);
        $reordered += $stmt->rowCount();
    }

    AuditLog::record([
        'action'         => 'admin.transactions_reorder',
        'actor_admin_id' => $actorId,
        'actor_role'     => $role,
        'target_user_id' => $userId,
        'before'         => [],
        'after'          => ['order' => array_values($order), 'count' => $reordered],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['reordered' => $reordered]);
