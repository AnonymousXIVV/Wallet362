<?php
declare(strict_types=1);

/**
 * CLI: apply any pending SQL migrations.
 *
 *   php api/migrate.php
 *
 * Idempotent — re-running after the latest migration is a no-op.
 */

require __DIR__ . '/src/Bootstrap.php';

$result = CIQ\Migrate::run();

echo "Applied migrations: ", (empty($result['applied']) ? '(none)' : implode(', ', $result['applied'])), PHP_EOL;
echo "Current schema version: ", $result['current'], PHP_EOL;
echo "Discovered files:", PHP_EOL;
foreach ($result['files'] as $f) {
    echo "  - ", basename($f), PHP_EOL;
}
