<?php
declare(strict_types=1);

namespace CIQ;

/**
 * Filesystem-driven migration runner.
 *
 * Looks for files matching   api/migrations/NNNN_*.sql
 * Applies any whose numeric prefix is greater than the current schema_version.
 * Each file is executed in a single SQLite transaction — atomic per file.
 */
final class Migrate
{
    /** @return array{applied:int[], current:int, files:array<int,string>} */
    public static function run(): array
    {
        $pdo = Db::pdo();

        // Ensure schema_migrations exists before reading it (first-run case).
        $pdo->exec(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY,
                applied_at TEXT    NOT NULL
            )"
        );

        $current = Db::schemaVersion();
        $files   = self::discover();
        $applied = [];

        foreach ($files as $version => $path) {
            if ($version <= $current) {
                continue;
            }
            $sql = file_get_contents($path);
            if ($sql === false) {
                throw new \RuntimeException("Cannot read migration: $path");
            }

            $pdo->beginTransaction();
            try {
                $pdo->exec($sql);
                $pdo->commit();
            } catch (\Throwable $e) {
                $pdo->rollBack();
                throw new \RuntimeException(
                    "Migration $version failed: " . $e->getMessage(),
                    0,
                    $e
                );
            }
            $applied[] = $version;
        }

        return [
            'applied' => $applied,
            'current' => Db::schemaVersion(),
            'files'   => array_values($files),
        ];
    }

    /** @return array<int,string> map of version => filepath, sorted ascending */
    private static function discover(): array
    {
        $out = [];
        foreach (glob(CIQ_MIGRATIONS . '/*.sql') ?: [] as $path) {
            $base = basename($path);
            if (preg_match('/^(\d+)_/', $base, $m)) {
                $out[(int)$m[1]] = $path;
            }
        }
        ksort($out);
        return $out;
    }
}
