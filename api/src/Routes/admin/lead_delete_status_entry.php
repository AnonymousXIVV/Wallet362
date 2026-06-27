<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/leads/{id}/status-history/{entry_id}
 *
 * Super Admin only. Permanently deletes a single status-history entry by ID.
 *
 * 200 → { lead: {...} }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$leadId  = (string)($_GET['lead_id']  ?? '');
$entryId = (string)($_GET['entry_id'] ?? '');
if ($leadId  === '') ciq_error('bad_request', 'lead id is required', 400);
if ($entryId === '') ciq_error('bad_request', 'entry id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only super admins can delete status history entries', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found or has been deleted', 404);

if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('forbidden', 'lead is outside your scope', 403);
}

$eStmt = $pdo->prepare('SELECT * FROM user_status_history WHERE id = :eid AND user_id = :uid LIMIT 1');
$eStmt->execute([':eid' => $entryId, ':uid' => $leadId]);
$entry = $eStmt->fetch();
if (!$entry) ciq_error('not_found', 'status history entry not found', 404);

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare('DELETE FROM user_status_history WHERE id = :eid AND user_id = :uid')
        ->execute([':eid' => $entryId, ':uid' => $leadId]);

    AuditLog::record([
        'action'         => 'admin.lead_delete_status_entry',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => ['entry_id' => $entryId, 'from_stage' => $entry['from_stage'], 'to_stage' => $entry['to_stage']],
        'after'          => ['deleted' => true],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
