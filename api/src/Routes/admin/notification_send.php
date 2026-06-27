<?php
declare(strict_types=1);

/**
 * POST /api/admin/notifications/send
 *
 * Sends a notification from an admin to one specific client user or to ALL
 * active (non-deleted) client users (broadcast).
 *
 * Body (JSON):
 *   user_id  string|null   Target user ID. null / omitted = broadcast to all.
 *   message  string        Notification text (1–1000 chars).
 *   kind     string        One of: info, security, transaction, system. Default: info.
 *
 * Only Super Admins and Office Managers may call this endpoint.
 *
 * 200: { ok: true, sent: <int> }
 */

use CIQ\Db;
use CIQ\Ulid;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();

$allowedRoles = ['Super Admin', 'Office Manager'];
if (!in_array($actor['role'], $allowedRoles, true)) {
    ciq_error('forbidden', 'Only Super Admins and Office Managers can send client notifications.', 403);
}

$body = json_decode(file_get_contents('php://input'), true) ?? [];

$userId  = isset($body['user_id']) && $body['user_id'] !== '' ? trim((string)$body['user_id']) : null;
$message = trim((string)($body['message'] ?? ''));
$kind    = trim((string)($body['kind']    ?? 'info'));

if ($message === '') {
    ciq_error('validation_error', 'message is required.', 422);
}
if (mb_strlen($message) > 1000) {
    ciq_error('validation_error', 'message must be 1000 characters or fewer.', 422);
}

$validKinds = ['info', 'security', 'transaction', 'system', 'warning', 'blocked', 'failed'];
if (!in_array($kind, $validKinds, true)) {
    ciq_error('validation_error', 'kind must be one of: info, security, transaction, system, warning, blocked, failed.', 422);
}

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

if ($userId !== null) {
    // Single-user send — verify the user exists and is not deleted.
    $check = $pdo->prepare(
        'SELECT id FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1'
    );
    $check->execute([':id' => $userId]);
    if (!$check->fetchColumn()) {
        ciq_error('not_found', 'User not found or has been deleted.', 404);
    }
    $targets = [$userId];
} else {
    // Broadcast — fetch all active (non-deleted) client users.
    $all = $pdo->query('SELECT id FROM users WHERE deleted_at IS NULL');
    $targets = $all->fetchAll(PDO::FETCH_COLUMN);
}

if (empty($targets)) {
    ciq_json(['ok' => true, 'sent' => 0]);
    exit;
}

// Snapshot recipient info for the log (single-user sends only).
$recipientName  = null;
$recipientEmail = null;
if ($userId !== null) {
    $snap = $pdo->prepare('SELECT name, email FROM users WHERE id = :id LIMIT 1');
    $snap->execute([':id' => $userId]);
    $snapRow        = $snap->fetch();
    $recipientName  = $snapRow['name']  ?? null;
    $recipientEmail = $snapRow['email'] ?? null;
}

// Generate the log ID first so we can stamp it on each notification row.
$logId = Ulid::generate();

// Prepare statements (log row inserted FIRST so the FK on notifications.log_id resolves).
$logIns = $pdo->prepare(
    'INSERT INTO sent_notifications_log
        (id, admin_id, admin_name, kind, message,
         is_broadcast, user_id, user_name, user_email,
         recipient_count, created_at)
     VALUES
        (:id, :admin_id, :admin_name, :kind, :msg,
         :broadcast, :uid, :uname, :uemail,
         :count, :now)'
);

$ins = $pdo->prepare(
    'INSERT INTO notifications (id, user_id, kind, message, log_id, read_at, created_at)
     VALUES (:id, :uid, :kind, :msg, :log_id, NULL, :now)'
);

$pdo->beginTransaction();
try {
    // 1. Write the log row first — notification rows reference it via FK.
    $logIns->execute([
        ':id'         => $logId,
        ':admin_id'   => $actor['id'],
        ':admin_name' => $actor['name'] ?? 'Admin',
        ':kind'       => $kind,
        ':msg'        => $message,
        ':broadcast'  => $userId === null ? 1 : 0,
        ':uid'        => $userId,
        ':uname'      => $recipientName,
        ':uemail'     => $recipientEmail,
        ':count'      => count($targets),
        ':now'        => $now,
    ]);

    // 2. Fan out notifications to each recipient, stamped with log_id.
    foreach ($targets as $uid) {
        $ins->execute([
            ':id'     => Ulid::generate(),
            ':uid'    => $uid,
            ':kind'   => $kind,
            ':msg'    => $message,
            ':log_id' => $logId,
            ':now'    => $now,
        ]);
    }

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json(['ok' => true, 'sent' => count($targets)]);
