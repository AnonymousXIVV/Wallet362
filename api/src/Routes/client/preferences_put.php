<?php
declare(strict_types=1);

/**
 * PUT /api/client/preferences
 *
 * Replaces the authenticated client's preference blob. The body must be
 * a JSON object under the key "preferences"; any value type that fits
 * inside JSON is allowed as a child. There is a soft size cap so a
 * runaway client can't fill the database with megabytes of state.
 *
 * Body (JSON): { preferences: { ... } }
 *
 * 200: { preferences: { ... } }   (the saved object, echoed back)
 * 400: body is missing / not an object / too large
 * 401: missing / invalid / expired token
 */

use CIQ\Db;
use CIQ\Lib\PriceAlerts;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

if (!array_key_exists('preferences', $body) || !is_array($body['preferences'])) {
    ciq_error('bad_request', 'preferences must be a JSON object', 400);
}

$prefs   = $body['preferences'];
$encoded = json_encode($prefs, JSON_UNESCAPED_SLASHES);

if ($encoded === false) {
    ciq_error('bad_request', 'preferences could not be encoded as JSON', 400);
}
if (strlen($encoded) > 65536) { // 64 KB cap is plenty for UI prefs
    ciq_error('bad_request', 'preferences payload exceeds 64KB', 400);
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$stmt = Db::pdo()->prepare(
    'INSERT INTO user_preferences (user_id, value, updated_at)
          VALUES (:uid, :val, :ts)
     ON CONFLICT(user_id) DO UPDATE SET
          value = excluded.value,
          updated_at = excluded.updated_at'
);
$stmt->execute([
    ':uid' => $user['id'],
    ':val' => $encoded,
    ':ts'  => $now,
]);

try {
    PriceAlerts::evaluateForUser($user['id'], $prefs);
} catch (\Throwable $e) {
    // Non-fatal: prefs still saved if alert evaluation fails.
}

ciq_json(['preferences' => (object)$prefs]);
