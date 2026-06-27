<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/{id}/reset-status
 *
 * Super Admin only. Resets the lead's stage back to 'New' and wipes the
 * entire user_status_history for this lead without leaving any trace.
 *
 * 200 → { lead: {...} }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$leadId = (string)($_GET['lead_id'] ?? '');
if ($leadId === '') ciq_error('bad_request', 'lead id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only super admins can reset status history', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found or has been deleted', 404);

if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('forbidden', 'lead is outside your scope', 403);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    // Wipe the entire status history — no trace left.
    $pdo->prepare('DELETE FROM user_status_history WHERE user_id = :id')
        ->execute([':id' => $leadId]);

    // Reset stage to New.
    $pdo->prepare("UPDATE users SET stage = 'New', updated_at = :ts WHERE id = :id")
        ->execute([':ts' => $now, ':id' => $leadId]);

    AuditLog::record([
        'action'         => 'admin.lead_reset_status',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => ['stage' => $lead['stage']],
        'after'          => ['stage' => 'New', 'status_history_cleared' => true],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
