<?php
declare(strict_types=1);

/**
 * GET /api/admin/settings
 *
 * Returns the current platform settings from the database.
 * Any authenticated admin can read settings.
 *
 * 200: { settings: { ...platformSettings } }
 * 401: not authenticated
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

AuthGuard::requireAdmin();

$row = Db::pdo()
    ->query("SELECT value FROM platform_settings WHERE key = 'main' LIMIT 1")
    ->fetch();

if (!$row) {
    ciq_json(['settings' => []]);
}

$settings = json_decode($row['value'], true) ?: [];
ciq_json(['settings' => $settings]);
