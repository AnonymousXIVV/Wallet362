<?php
declare(strict_types=1);

/**
 * PUT /api/admin/settings
 *
 * Saves platform settings (branding, hero text, colors, toggles, fees,
 * custom themes, etc.). Super Admin only.
 *
 * Request body (JSON): the full settings object (or a partial update).
 *
 * 200: { settings: { ...saved } }
 * 400: invalid body
 * 401: not authenticated
 * 403: not Super Admin
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] !== 'Super Admin') {
    ciq_error('forbidden', 'only Super Admin may update platform settings', 403);
}

$body = ciq_json_body();
if (empty($body)) {
    ciq_error('bad_request', 'request body must be a non-empty JSON object', 400);
}

// Allowed top-level keys — stray fields are silently dropped.
$allowed = [
    'platformName', 'platformAbbreviation', 'cardBrandName',
    'cardBrandFollowsPlatformName', 'platformYear',
    'platformPhone', 'platformAddress', 'supportEmail',
    'heroHeader', 'heroStatement', 'baseCurrency',
    'registrationEnabled', 'kycRequiredForWithdrawals',
    'twoFactorAuthEnabled', 'sessionTimeoutMinutes', 'maxFailedLoginAttempts',
    'primaryColor', 'secondaryColor', 'accentColor',
    'buttonColor', 'backgroundColor', 'textColor',
    'cardTypes',
    'userFees',              // global fee schedule { depositFee, withdrawalFee, tradingFee, ... }
    'clientFees',           // per-client fee overrides { [clientId]: { ... } }
    'customThemes',         // admin-defined color palette library
    'availableDepositAssets', // string[] — which ticker symbols clients can deposit
];

$clean = [];
foreach ($allowed as $k) {
    if (array_key_exists($k, $body)) {
        $clean[$k] = $body[$k];
    }
}

if (empty($clean)) {
    ciq_error('bad_request', 'no valid settings fields found in request body', 400);
}

$pdo = Db::pdo();

// Load existing row so we can diff and do a proper merge.
$existing     = $pdo->query("SELECT value FROM platform_settings WHERE key = 'main' LIMIT 1")->fetch();
$existingData = $existing ? (json_decode($existing['value'], true) ?: []) : [];
$merged       = array_merge($existingData, $clean);

$now  = gmdate('Y-m-d\TH:i:s\Z');
$json = json_encode($merged, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

// Persist updated settings.
$pdo->prepare(
    "INSERT INTO platform_settings (key, value, updated_at)
     VALUES ('main', :v, :ts)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
)->execute([':v' => $json, ':ts' => $now]);

// Compute which top-level keys actually changed value.
$changedKeys = [];
foreach ($clean as $k => $v) {
    $oldVal = $existingData[$k] ?? null;
    if (json_encode($oldVal) !== json_encode($v)) {
        $changedKeys[] = $k;
    }
}

// Record to settings history (used by the History tab in the admin panel).
$adminName = $actor['name'] ?? ($actor['email'] ?? $actor['id']);
$pdo->prepare(
    "INSERT INTO platform_settings_history
       (admin_id, admin_name, admin_role, changed_at, snapshot, keys_changed)
     VALUES (:aid, :aname, :arole, :ts, :snap, :keys)"
)->execute([
    ':aid'   => $actor['id'],
    ':aname' => $adminName,
    ':arole' => $actor['role'],
    ':ts'    => $now,
    ':snap'  => $json,
    ':keys'  => json_encode($changedKeys, JSON_UNESCAPED_UNICODE),
]);

AuditLog::record([
    'action'         => 'admin.settings_update',
    'actor_admin_id' => $actor['id'],
    'actor_role'     => $actor['role'],
    'after'          => ['keys_updated' => $changedKeys],
]);

ciq_json(['settings' => $merged]);
