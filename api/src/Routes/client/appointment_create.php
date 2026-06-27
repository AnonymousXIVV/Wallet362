<?php
declare(strict_types=1);

/**
 * POST /api/client/appointments
 *
 * Creates a new appointment for the authenticated client.
 *
 * Body (JSON):
 *   title   string  required, max 200 chars
 *   date    string  required ISO date/datetime
 *   notes   string  optional, max 1000 chars
 *   type    string  optional: call|meeting|followup|other (default: call)
 *
 * 201: { appointment: { id, title, date, notes, type, status, created_at } }
 * 400: validation error
 * 422: appointment limit (50) reached
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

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

$stmt = $pdo->prepare('SELECT appointments FROM users WHERE id = :id');
$stmt->execute([':id' => $user['id']]);
$row = $stmt->fetch();

$appointments = [];
if ($row && !empty($row['appointments'])) {
    $decoded = json_decode($row['appointments'], true);
    if (is_array($decoded)) {
        $appointments = $decoded;
    }
}

if (count($appointments) >= 50) {
    ciq_error('unprocessable', 'maximum of 50 appointments reached', 422);
}

$newAppointment = [
    'id'         => bin2hex(random_bytes(8)),
    'title'      => $title,
    'date'       => $date,
    'notes'      => $notes,
    'type'       => $type,
    'status'     => 'scheduled',
    'created_at' => gmdate('Y-m-d\TH:i:s\Z'),
];

$appointments[] = $newAppointment;

$pdo->prepare('UPDATE users SET appointments = :appts WHERE id = :id')
    ->execute([
        ':appts' => json_encode($appointments, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ':id'    => $user['id'],
    ]);

http_response_code(201);
ciq_json(['appointment' => $newAppointment]);
