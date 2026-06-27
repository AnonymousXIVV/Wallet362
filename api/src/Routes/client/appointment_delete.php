<?php
declare(strict_types=1);

/**
 * DELETE /api/client/appointments/{id}
 *
 * Removes a single appointment from the authenticated client's list.
 *
 * 200: { deleted: true }
 * 404: appointment not found
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user   = AuthGuard::requireClient();
$apptId = $_GET['appt_id'] ?? '';

if ($apptId === '') {
    ciq_error('bad_request', 'appointment id is required', 400);
}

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

$found = false;
$filtered = array_values(array_filter($appointments, function (array $a) use ($apptId, &$found): bool {
    if ($a['id'] === $apptId) {
        $found = true;
        return false;
    }
    return true;
}));

if (!$found) {
    ciq_error('not_found', 'appointment not found', 404);
}

$pdo->prepare('UPDATE users SET appointments = :appts WHERE id = :id')
    ->execute([
        ':appts' => json_encode($filtered, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ':id'    => $user['id'],
    ]);

ciq_json(['deleted' => true]);
