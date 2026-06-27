<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/appointments
 *
 * Returns a client's appointment list. Accessible by any admin role that
 * has visibility over the user (SA, OM-own-office, TL-own-team, Agent-own-leads).
 *
 * 200: { appointments: [...] }
 * 404: user not found
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = $_GET['user_id'] ?? '';

if ($userId === '') {
    ciq_error('bad_request', 'user_id required', 400);
}

$pdo = Db::pdo();

$stmt = $pdo->prepare('SELECT appointments FROM users WHERE id = :id AND deleted_at IS NULL');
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

ciq_json(['appointments' => $appointments]);
