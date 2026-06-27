<?php
declare(strict_types=1);

/**
 * GET /api/client/preferences
 *
 * Returns the JSON preference blob for the authenticated client.
 * Used for things the wallet UI needs to remember across devices
 * (favorited assets, dismissed banners, table sort, ...).
 *
 * 200: { preferences: { ... } }   (empty object if nothing saved yet)
 * 401: missing / invalid / expired token
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();

$stmt = Db::pdo()->prepare(
    'SELECT value FROM user_preferences WHERE user_id = :uid LIMIT 1'
);
$stmt->execute([':uid' => $user['id']]);
$row = $stmt->fetch();

$prefs = [];
if ($row && is_string($row['value']) && $row['value'] !== '') {
    $decoded = json_decode($row['value'], true);
    if (is_array($decoded)) {
        $prefs = $decoded;
    }
}

ciq_json(['preferences' => (object)$prefs]);
