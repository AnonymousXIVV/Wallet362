<?php
declare(strict_types=1);

/**
 * GET /api/client/appointments
 *
 * Returns the authenticated client's appointment list (stored as a JSON
 * blob on the users row). Returns [] when no appointments exist yet.
 *
 * 200: { appointments: [ { id, title, date, notes, type, status, created_at }, ... ] }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();

$stmt = Db::pdo()->prepare('SELECT appointments FROM users WHERE id = :id');
$stmt->execute([':id' => $user['id']]);
$row = $stmt->fetch();

$appointments = [];
if ($row && !empty($row['appointments'])) {
    $decoded = json_decode($row['appointments'], true);
    if (is_array($decoded)) {
        $appointments = $decoded;
    }
}

ciq_json(['appointments' => $appointments]);
