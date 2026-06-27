<?php
declare(strict_types=1);

/**
 * CLI: create or reset an admin row.
 *
 *   php api/seed_admin.php <email> <password> "<name>" [role]
 *
 * role defaults to "Super Admin". If the email already exists, the password
 * and name are updated in place (so it doubles as a "reset password").
 */

require __DIR__ . '/src/Bootstrap.php';

use CIQ\Db;
use CIQ\Password;
use CIQ\Ulid;

if ($argc < 4) {
    fwrite(STDERR, "Usage: php api/seed_admin.php <email> <password> \"<name>\" [role]\n");
    fwrite(STDERR, "  role: 'Super Admin' (default) | 'Office Manager' | 'Team Leader' | 'Agent'\n");
    exit(2);
}

[$_, $email, $password, $name] = $argv;
$role = $argv[4] ?? 'Super Admin';

$validRoles = ['Super Admin', 'Office Manager', 'Team Leader', 'Agent'];
if (!in_array($role, $validRoles, true)) {
    fwrite(STDERR, "Invalid role: $role\n");
    exit(2);
}

$email = strtolower(trim($email));
$pdo   = Db::pdo();
$now   = gmdate('Y-m-d\TH:i:s\Z');
$hash  = Password::hash($password);

$existing = $pdo->prepare('SELECT id FROM admins WHERE email = :email');
$existing->execute([':email' => $email]);
$row = $existing->fetch();

if ($row) {
    $pdo->prepare(
        'UPDATE admins
            SET name = :name, password_hash = :hash, plain_password = :pw,
                role = :role, status = "Active"
          WHERE id = :id'
    )->execute([
        ':name' => $name, ':hash' => $hash, ':pw' => $password,
        ':role' => $role, ':id' => $row['id'],
    ]);
    echo "Updated admin: $email ({$row['id']})\n";
} else {
    $id = Ulid::generate();
    $pdo->prepare(
        'INSERT INTO admins (id, name, email, password_hash, plain_password, role, status, created_at)
         VALUES (:id, :name, :email, :hash, :pw, :role, "Active", :created_at)'
    )->execute([
        ':id'         => $id,
        ':name'       => $name,
        ':email'      => $email,
        ':hash'       => $hash,
        ':pw'         => $password,
        ':role'       => $role,
        ':created_at' => $now,
    ]);
    echo "Created admin: $email ($id)\n";
}

echo "Role: $role\n";
