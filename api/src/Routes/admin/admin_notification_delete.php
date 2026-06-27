<?php
declare(strict_types=1);

/**
 * DELETE /api/admin/notifications/{id}  — delete a single admin notification
 * DELETE /api/admin/notifications/clear — clear all admin notifications for the current user
 *
 * 200: { deleted: true, id: "..." }  or  { cleared: true, count: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$notifId = trim((string)($_GET['notif_id'] ?? ''));

if ($notifId !== '') {
    $stmt = $pdo->prepare(
        'SELECT id FROM admin_notifications WHERE id = :id AND admin_id = :aid LIMIT 1'
    );
    $stmt->execute([':id' => $notifId, ':aid' => $actor['id']]);
    if (!$stmt->fetch()) {
        ciq_error('not_found', 'notification not found', 404);
    }
    $pdo->prepare('DELETE FROM admin_notifications WHERE id = :id AND admin_id = :aid')
        ->execute([':id' => $notifId, ':aid' => $actor['id']]);
    ciq_json(['deleted' => true, 'id' => $notifId]);
}

// Clear all admin notifications for this user.
$countStmt = $pdo->prepare('SELECT COUNT(*) FROM admin_notifications WHERE admin_id = :aid');
$countStmt->execute([':aid' => $actor['id']]);
$count = (int)$countStmt->fetchColumn();

$pdo->prepare('DELETE FROM admin_notifications WHERE admin_id = :aid')
    ->execute([':aid' => $actor['id']]);

ciq_json(['cleared' => true, 'count' => $count]);
