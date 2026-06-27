<?php
declare(strict_types=1);
require __DIR__ . '/../src/Bootstrap.php';
$pdo = CIQ\Db::pdo();
echo 'schema_version: ' . CIQ\Db::schemaVersion() . PHP_EOL;
echo 'users: ' . $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() . PHP_EOL;
echo 'admins: ' . $pdo->query('SELECT COUNT(*) FROM admins')->fetchColumn() . PHP_EOL;
foreach ($pdo->query('SELECT email, status, CASE WHEN client_password IS NOT NULL AND client_password != "" THEN 1 ELSE 0 END AS has_client_pwd, CASE WHEN password_hash IS NOT NULL AND password_hash != "" THEN 1 ELSE 0 END AS has_hash FROM users ORDER BY created_at DESC LIMIT 8') as $r) {
    echo "user {$r['email']} status={$r['status']} client_pwd={$r['has_client_pwd']} hash={$r['has_hash']}" . PHP_EOL;
}
foreach ($pdo->query('SELECT email, role, status FROM admins LIMIT 5') as $r) {
    echo "admin {$r['email']} role={$r['role']} status={$r['status']}" . PHP_EOL;
}
$u = $pdo->query("SELECT email, client_password FROM users WHERE email = 'jim.cole@gmail.com' LIMIT 1")->fetch();
if ($u) {
    echo "sample_login user={$u['email']} password={$u['client_password']}" . PHP_EOL;
}
$a = $pdo->query("SELECT email, plain_password FROM admins WHERE email = 'sa@chainiq.local' LIMIT 1")->fetch();
if ($a) {
    echo "sample_login admin={$a['email']} password={$a['plain_password']}" . PHP_EOL;
}
