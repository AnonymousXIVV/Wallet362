<?php
declare(strict_types=1);

/**
 * GET /api/platform/settings
 *
 * Public endpoint — no auth required.
 * Returns the current platform branding/UI settings so that the user
 * landing page can render the correct theme, name, and hero text
 * server-side on every load, regardless of localStorage state.
 *
 * 200: { settings: { ...platformSettings } }
 */

use CIQ\Db;

$row = Db::pdo()
    ->query("SELECT value FROM platform_settings WHERE key = 'main' LIMIT 1")
    ->fetch();

if (!$row) {
    ciq_json(['settings' => (object)[]]);
}

$settings = json_decode($row['value'], true) ?: [];
ciq_json(['settings' => $settings]);
