<?php
declare(strict_types=1);

/**
 * POST /api/admin/notifications/read-all
 *
 * Marks every admin_notifications row for the caller as read. Idempotent.
 *
 * 200: { ok: true, marked: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$now = gmdate('Y-m-d\TH:i:s\Z');
$stmt = Db::pdo()->prepare(
    'UPDATE admin_notifications SET read_at = :now
      WHERE admin_id = :aid AND read_at IS NULL'
);
$stmt->execute([':now' => $now, ':aid' => $actor['id']]);

ciq_json(['ok' => true, 'marked' => $stmt->rowCount()]);
