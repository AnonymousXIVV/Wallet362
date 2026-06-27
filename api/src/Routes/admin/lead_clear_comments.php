<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/leads/{id}/comments
 *
 * Super Admin only. Permanently deletes all comments for this lead and
 * clears the last_comment_date field. No trace is left.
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
    ciq_error('forbidden', 'only super admins can clear comments', 403);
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
    $pdo->prepare('DELETE FROM user_comments WHERE user_id = :id')
        ->execute([':id' => $leadId]);

    $pdo->prepare("UPDATE users SET last_comment_date = NULL, updated_at = :ts WHERE id = :id")
        ->execute([':ts' => $now, ':id' => $leadId]);

    AuditLog::record([
        'action'         => 'admin.lead_clear_comments',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => ['last_comment_date' => $lead['last_comment_date']],
        'after'          => ['last_comment_date' => null, 'comments_cleared' => true],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
