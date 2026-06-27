<?php
declare(strict_types=1);

/**
 * PATCH /api/client/profile
 *
 * Updates the client's display profile. Email and password are not changed
 * here (separate endpoints exist for those because each requires the current
 * password as a confirmation step).
 *
 * Body (JSON, all optional — fields omitted are left untouched):
 *   name     string  1..120 chars
 *   phone    string  null OR 1..40 chars
 *   country  string  null OR 1..80 chars
 *
 * 200: { user: { id, name, email, phone, country, updated_at } }
 * 400: invalid field shape
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$body = ciq_json_body();

$updates = [];
$params  = [':id' => $user['id']];
$before  = [];
$after   = [];

if (array_key_exists('name', $body)) {
    $name = trim((string)$body['name']);
    if ($name === '' || mb_strlen($name) > 120) {
        ciq_error('bad_request', 'name must be 1..120 characters', 400);
    }
    // Split combined name into first_name / last_name so the admin panel
    // (which reads those columns) stays in sync with the client portal.
    $parts = preg_split('/\s+/', $name, 2);
    $firstName = $parts[0] ?? '';
    $lastName  = $parts[1] ?? '';

    $updates[] = 'name = :name';
    $updates[] = 'first_name = :first_name';
    $updates[] = 'last_name = :last_name';
    $params[':name']       = $name;
    $params[':first_name'] = $firstName;
    $params[':last_name']  = $lastName;
    $before['name']       = $user['name'];
    $after['name']        = $name;
    $after['first_name']  = $firstName;
    $after['last_name']   = $lastName;
}

if (array_key_exists('phone', $body)) {
    $phone = $body['phone'];
    if ($phone === null || $phone === '') {
        $params[':phone'] = null;
    } else {
        $phone = trim((string)$phone);
        if (mb_strlen($phone) > 40) {
            ciq_error('bad_request', 'phone exceeds 40 characters', 400);
        }
        $params[':phone'] = $phone;
    }
    $updates[] = 'phone = :phone';
    $before['phone'] = $user['phone'];
    $after['phone']  = $params[':phone'];
}

if (array_key_exists('country', $body)) {
    $country = $body['country'];
    if ($country === null || $country === '') {
        $params[':country'] = null;
    } else {
        $country = trim((string)$country);
        if (mb_strlen($country) > 80) {
            ciq_error('bad_request', 'country exceeds 80 characters', 400);
        }
        $params[':country'] = $country;
    }
    $updates[] = 'country = :country';
    $before['country'] = $user['country'];
    $after['country']  = $params[':country'];
}

if (empty($updates)) {
    ciq_error('bad_request', 'no updatable fields provided (allowed: name, phone, country)', 400);
}

$now = gmdate('Y-m-d\TH:i:s\Z');
$updates[] = 'updated_at = :updated_at';
$params[':updated_at'] = $now;

$pdo = Db::pdo();
$pdo->beginTransaction();
try {
    $sql = 'UPDATE users SET ' . implode(', ', $updates) . ' WHERE id = :id';
    $pdo->prepare($sql)->execute($params);

    AuditLog::record([
        'action'         => 'client.profile_update',
        'target_user_id' => $user['id'],
        'before'         => $before,
        'after'          => $after,
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'user' => [
        'id'         => $user['id'],
        'name'       => $params[':name']    ?? $user['name'],
        'email'      => $user['email'],
        'phone'      => array_key_exists(':phone', $params)   ? $params[':phone']   : $user['phone'],
        'country'    => array_key_exists(':country', $params) ? $params[':country'] : $user['country'],
        'updated_at' => $now,
    ],
]);
