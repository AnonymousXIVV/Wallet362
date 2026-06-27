<?php
declare(strict_types=1);

/**
 * POST /api/client/profile/avatar/preset
 *
 * Saves a preset avatar key to the user's profile.
 * Pass key="" (empty string) to clear the avatar and revert to initials.
 *
 * Body (JSON):
 *   key  string  preset identifier (e.g. "preset:moon") or "" to clear
 *
 * 200: { avatar_url: "preset:moon" } | { avatar_url: null }
 * 400: missing or invalid key
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

$validKeys = [
    'preset:moon', 'preset:star', 'preset:lightning', 'preset:wave',
    'preset:shield', 'preset:leaf', 'preset:heart', 'preset:crown',
    'preset:ring', 'preset:paw', 'preset:rocket', 'preset:flower',
    'preset:flame', 'preset:tree', 'preset:cloud', 'preset:diamond',
];

$key = trim((string)($body['key'] ?? ''));

$clearing = ($key === '');

if (!$clearing && !in_array($key, $validKeys, true)) {
    ciq_error('bad_request', 'invalid avatar preset key', 400);
}

$storeValue = $clearing ? null : $key;
$now        = gmdate('Y-m-d\TH:i:s\Z');

Db::pdo()
    ->prepare('UPDATE users SET avatar_url = :url, updated_at = :now WHERE id = :id')
    ->execute([':url' => $storeValue, ':now' => $now, ':id' => $user['id']]);

AuditLog::record([
    'action'         => 'client.avatar_preset',
    'target_user_id' => $user['id'],
    'after'          => ['avatar_url' => $storeValue],
]);

ciq_json(['avatar_url' => $storeValue]);
