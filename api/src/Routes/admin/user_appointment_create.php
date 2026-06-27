<?php
declare(strict_types=1);

/**
 * POST /api/admin/users/{id}/appointments
 *
 * Creates an appointment on behalf of a client (e.g. a scheduled call
 * booked by an agent). Records who created it and writes an audit entry.
 *
 * Body (JSON):
 *   title   string  required, max 200 chars
 *   date    string  required ISO date/datetime
 *   notes   string  optional, max 1000 chars
 *   type    string  optional: call|meeting|followup|other (default: call)
 *
 * 201: { appointment: { ... } }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = $_GET['user_id'] ?? '';

if ($userId === '') {
    ciq_error('bad_request', 'user_id required', 400);
}

$body  = ciq_json_body();
$title = trim((string)($body['title'] ?? ''));
$date  = trim((string)($body['date']  ?? ''));

if ($title === '') {
    ciq_error('bad_request', 'title is required', 400);
}
if ($date === '') {
    ciq_error('bad_request', 'date is required', 400);
}
if (mb_strlen($title) > 200) {
    ciq_error('bad_request', 'title exceeds 200 characters', 400);
}

$allowedTypes = ['call', 'meeting', 'followup', 'other'];
$type  = in_array($body['type'] ?? '', $allowedTypes, true) ? $body['type'] : 'call';
$notes = mb_substr(trim((string)($body['notes'] ?? '')), 0, 1000);

$pdo = Db::pdo();

$stmt = $pdo->prepare('SELECT id, appointments FROM users WHERE id = :id AND deleted_at IS NULL');
$stmt->execute([':id' => $userId]);
$row = $stmt->fetch();

if (!$row) {
    ciq_error('not_found', 'user not found', 404);
}

$appointments = [];
if (!empty($row['appointments'])) {
    $decoded = json_decode($row['appointments'], true);
    if (is_array($decoded)) {
        $appointments = $decoded;
    }
}

if (count($appointments) >= 50) {
    ciq_error('unprocessable', 'appointment limit reached for this user', 422);
}

$newAppointment = [
    'id'                  => bin2hex(random_bytes(8)),
    'title'               => $title,
    'date'                => $date,
    'notes'               => $notes,
    'type'                => $type,
    'status'              => 'scheduled',
    'created_by_admin_id' => $actor['id'],
    'created_by_name'     => $actor['name'],
    'created_at'          => gmdate('Y-m-d\TH:i:s\Z'),
];

$appointments[] = $newAppointment;

$pdo->prepare('UPDATE users SET appointments = :appts WHERE id = :id')
    ->execute([
        ':appts' => json_encode($appointments, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ':id'    => $userId,
    ]);

AuditLog::record([
    'action'         => 'admin.appointment_create',
    'target_user_id' => $userId,
    'after'          => $newAppointment,
]);

http_response_code(201);
ciq_json(['appointment' => $newAppointment]);
