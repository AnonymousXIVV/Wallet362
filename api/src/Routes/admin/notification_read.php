<?php
declare(strict_types=1);

/**
 * POST /api/admin/notifications/{id}/read
 *
 * Marks a single notification read. 404s if it doesn't belong to the caller.
 *
 * 200: { ok: true }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$id    = trim((string)($_GET['notif_id'] ?? ''));
if ($id === '') ciq_error('bad_request', 'notification id is required', 400);

$now = gmdate('Y-m-d\TH:i:s\Z');
$stmt = Db::pdo()->prepare(
    'UPDATE admin_notifications
        SET read_at = :now
      WHERE id = :id AND admin_id = :aid AND read_at IS NULL'
);
$stmt->execute([':now' => $now, ':id' => $id, ':aid' => $actor['id']]);

if ($stmt->rowCount() === 0) {
    // either no such row OR already read — both are 200 to keep the UI simple
    ciq_json(['ok' => true, 'changed' => false]);
}
ciq_json(['ok' => true, 'changed' => true]);
