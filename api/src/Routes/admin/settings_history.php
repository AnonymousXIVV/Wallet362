<?php
declare(strict_types=1);

/**
 * GET /api/admin/settings/history
 *
 * Returns the most recent settings-change records so the admin panel
 * can render a full audit trail of who changed what and when.
 *
 * Query params:
 *   limit  (default 50, max 100)
 *   offset (default 0)
 *
 * 200: { history: [ { id, admin_id, admin_name, admin_role, changed_at,
 *                      keys_changed, snapshot } ], total, limit, offset }
 * 401: not authenticated
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

AuthGuard::requireAdmin();

$limit  = max(1, min(100, (int)($_GET['limit']  ?? 50)));
$offset = max(0, (int)($_GET['offset'] ?? 0));

$pdo   = Db::pdo();
$total = (int)$pdo->query("SELECT COUNT(*) FROM platform_settings_history")->fetchColumn();

$rows = $pdo->prepare(
    "SELECT id, admin_id, admin_name, admin_role, changed_at, keys_changed, snapshot
       FROM platform_settings_history
      ORDER BY changed_at DESC
      LIMIT :lim OFFSET :off"
);
$rows->bindValue(':lim', $limit, PDO::PARAM_INT);
$rows->bindValue(':off', $offset, PDO::PARAM_INT);
$rows->execute();

$history = array_map(static function (array $row): array {
    $row['keys_changed'] = json_decode($row['keys_changed'], true) ?: [];
    $row['snapshot']     = json_decode($row['snapshot'],     true) ?: [];
    return $row;
}, $rows->fetchAll());

ciq_json([
    'history' => $history,
    'total'   => $total,
    'limit'   => $limit,
    'offset'  => $offset,
]);
