<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/{id}/restore
 *
 * Restores a soft-deleted person row from the unified `users` table.
 * Super Admin only.
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$leadId = (string)($_GET['lead_id'] ?? '');
if ($leadId === '') ciq_error('bad_request', 'lead id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may restore deleted leads', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM users WHERE id = :id LIMIT 1');
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found', 404);
if ($lead['deleted_at'] === null) {
    ciq_error('conflict', 'lead is not in the bin', 409);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE users SET deleted_at = NULL, deleted_by = NULL, updated_at = :ts
          WHERE id = :id'
    )->execute([':ts' => $now, ':id' => $leadId]);

    AuditLog::record([
        'action'         => 'admin.lead_restore',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => ['deleted_at' => $lead['deleted_at']],
        'after'          => ['deleted_at' => null],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
