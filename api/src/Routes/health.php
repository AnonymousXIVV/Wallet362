<?php
declare(strict_types=1);

/**
 * GET /api/health
 *
 * Verifies:
 *   - PHP is running
 *   - The SQLite file is reachable
 *   - The expected migration is applied
 *   - All 10 core tables exist with row counts
 *
 * Returns 200 when ok=true, 503 when something is missing so any
 * uptime checker can rely on the status code.
 */

use CIQ\Db;

$expectedTables  = [
    'offices',
    'teams',
    'admins',
    'users',
    'balances',
    'cards',
    'transactions',
    'kyc_documents',
    'messages',
    'audit_log',
];

$response = [
    'ok'              => false,
    'service'         => 'chain-iq-api',
    'php_version'     => PHP_VERSION,
    'time'            => gmdate('Y-m-d\TH:i:s\Z'),
    'db_path'         => CIQ_DB_PATH,
    'db_exists'       => is_file(CIQ_DB_PATH),
    'schema_version'  => 0,
    'expected_schema' => null,
    'tables'          => [],
    'missing_tables'  => [],
];

try {
    Db::pdo();                                              // open the connection
    $response['schema_version'] = Db::schemaVersion();

    $present = Db::listTables();
    $missing = array_values(array_diff($expectedTables, $present));

    $tableInfo = [];
    foreach ($expectedTables as $t) {
        $count = Db::tryCount($t);
        $tableInfo[$t] = $count >= 0
            ? ['exists' => true,  'rows' => $count]
            : ['exists' => false, 'rows' => null];
    }

    $response['tables']         = $tableInfo;
    $response['missing_tables'] = $missing;

    $response['ok'] =
        $response['schema_version'] > 0
        && empty($missing);
} catch (\Throwable $e) {
    $response['error'] = $e->getMessage();
}

ciq_json($response, $response['ok'] ? 200 : 503);
