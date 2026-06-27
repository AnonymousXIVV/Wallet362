<?php
declare(strict_types=1);

/**
 * api/bin/audit_snapshot.php
 *
 * Append-only export of audit_log rows since the last snapshot. Run from
 * cron (nightly) or manually:
 *
 *   php api/bin/audit_snapshot.php
 *
 * Behavior:
 *   - Reads audit_export_state.last_exported_at (single 'audit_log' row).
 *   - Selects every audit_log row created since that timestamp.
 *   - Writes them as one NDJSON file under api/storage/audit_exports/
 *     named by the export window (audit_YYYYMMDDHHMMSS_to_YYYYMMDDHHMMSS.ndjson).
 *   - On success advances last_exported_at to the new high-water mark.
 *
 * The point isn't backup (the SQLite file is the backup) — it's tamper
 * detection. A sealed export pinned outside the DB makes silent edits to
 * the live audit_log discoverable by diffing.
 */

require __DIR__ . '/../src/Bootstrap.php';

use CIQ\Db;

$pdo = Db::pdo();

$state = $pdo->query(
    "SELECT last_exported_at FROM audit_export_state WHERE id = 1 LIMIT 1"
)->fetch();
$since = ($state && $state['last_exported_at']) ? $state['last_exported_at'] : '1970-01-01T00:00:00Z';

$now = gmdate('Y-m-d\TH:i:s\Z');

$rows = $pdo->prepare(
    'SELECT * FROM audit_log
      WHERE created_at >= :since AND created_at < :now
      ORDER BY created_at ASC, id ASC'
);
$rows->execute([':since' => $since, ':now' => $now]);

// All runtime data lives under api/storage/ (CIQ_STORAGE from Bootstrap.php).
$dir = CIQ_STORAGE . '/audit_exports';
if (!is_dir($dir) && !mkdir($dir, 0775, true) && !is_dir($dir)) {
    fwrite(STDERR, "audit_snapshot: cannot create $dir\n");
    exit(1);
}

$nameSince = preg_replace('/[^0-9]/', '', $since);
$nameTo    = preg_replace('/[^0-9]/', '', $now);
$file = "$dir/audit_{$nameSince}_to_{$nameTo}.ndjson";
$fh = fopen($file, 'wb');
if ($fh === false) {
    fwrite(STDERR, "audit_snapshot: cannot open $file for write\n");
    exit(1);
}

$count = 0;
while ($r = $rows->fetch()) {
    fwrite($fh, json_encode($r, JSON_UNESCAPED_SLASHES) . "\n");
    $count++;
}
fclose($fh);

if ($count === 0) {
    @unlink($file);
    echo "audit_snapshot: no new rows since $since\n";
    // Still bump the cursor so we don't keep re-checking the same window.
}

$pdo->prepare(
    "UPDATE audit_export_state
        SET last_exported_at = :ts, last_run_at = :ts
      WHERE id = 1"
)->execute([':ts' => $now]);

echo "audit_snapshot: exported $count rows to " . basename($file) . "\n";
