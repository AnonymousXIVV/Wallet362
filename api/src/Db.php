<?php
declare(strict_types=1);

namespace CIQ;

use PDO;
use PDOException;

/**
 * Thin PDO wrapper. Single SQLite connection per request, foreign keys on,
 * exceptions on errors, prepared statements always.
 */
final class Db
{
    private static ?PDO $pdo = null;

    public static function pdo(): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }

        $dbPath = CIQ_DB_PATH;
        $dsn    = 'sqlite:' . $dbPath;

        $pdo = new PDO($dsn, null, null, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
        $pdo->exec('PRAGMA foreign_keys = ON;');
        $pdo->exec('PRAGMA journal_mode = WAL;');
        $pdo->exec('PRAGMA synchronous = NORMAL;');
        $pdo->exec('PRAGMA busy_timeout = 5000;');   // wait up to 5s on write contention
        $pdo->exec('PRAGMA cache_size = -10000;');   // 10 MB page cache per connection
        $pdo->exec('PRAGMA mmap_size = 134217728;'); // 128 MB memory-mapped I/O

        self::$pdo = $pdo;
        return $pdo;
    }

    /**
     * Returns the highest applied migration version, or 0 if the table
     * doesn't exist yet.
     */
    public static function schemaVersion(): int
    {
        try {
            $row = self::pdo()
                ->query('SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations')
                ->fetch();
            return (int)($row['v'] ?? 0);
        } catch (PDOException) {
            return 0;
        }
    }

    /** Counts rows in a table, returning -1 if the table is missing. */
    public static function tryCount(string $table): int
    {
        try {
            $row = self::pdo()->query("SELECT COUNT(*) AS c FROM \"$table\"")->fetch();
            return (int)($row['c'] ?? 0);
        } catch (PDOException) {
            return -1;
        }
    }

    /** Lists all user table names (excludes sqlite_* and internal). */
    public static function listTables(): array
    {
        $stmt = self::pdo()->query(
            "SELECT name FROM sqlite_master
              WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
              ORDER BY name"
        );
        return array_column($stmt->fetchAll(), 'name');
    }
}
