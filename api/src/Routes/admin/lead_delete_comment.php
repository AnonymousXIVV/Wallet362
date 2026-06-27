<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/leads/{id}/comments/{comment_id}
 *
 * Super Admin only. Permanently deletes a single comment by ID.
 *
 * 200 → { lead: {...} }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$leadId    = (string)($_GET['lead_id']    ?? '');
$commentId = (string)($_GET['comment_id'] ?? '');
if ($leadId === '')    ciq_error('bad_request', 'lead id is required', 400);
if ($commentId === '') ciq_error('bad_request', 'comment id is required', 400);

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only super admins can delete comments', 403);
}

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found or has been deleted', 404);

if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('forbidden', 'lead is outside your scope', 403);
}

$cStmt = $pdo->prepare('SELECT * FROM user_comments WHERE id = :cid AND user_id = :uid LIMIT 1');
$cStmt->execute([':cid' => $commentId, ':uid' => $leadId]);
$comment = $cStmt->fetch();
if (!$comment) ciq_error('not_found', 'comment not found', 404);

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare('DELETE FROM user_comments WHERE id = :cid AND user_id = :uid')
        ->execute([':cid' => $commentId, ':uid' => $leadId]);

    $remaining = $pdo->prepare(
        'SELECT created_at FROM user_comments WHERE user_id = :uid ORDER BY created_at DESC LIMIT 1'
    );
    $remaining->execute([':uid' => $leadId]);
    $lastRow = $remaining->fetch();
    $lastDate = $lastRow ? substr($lastRow['created_at'], 0, 10) : null;

    $pdo->prepare("UPDATE users SET last_comment_date = :lcd, updated_at = :ts WHERE id = :id")
        ->execute([':lcd' => $lastDate, ':ts' => $now, ':id' => $leadId]);

    AuditLog::record([
        'action'         => 'admin.lead_delete_comment',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $actor['role'],
        'before'         => ['comment_id' => $commentId, 'text' => $comment['text']],
        'after'          => ['deleted' => true],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
