<?php
declare(strict_types=1);

/**
 * POST /api/client/kyc/profile
 *
 * Step 1 of the KYC wizard: save personal information.
 *
 * Body (JSON):
 *   first_name  string  required
 *   last_name   string  required
 *   phone       string  required
 *   dob         string  optional  YYYY-MM-DD
 *   address     string  required
 *   city        string  required
 *   country     string  required
 *
 * 200: { ok: true }
 * 400: missing required fields
 * 401: not authenticated
 * 409: KYC already approved (no re-submission without admin reset)
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();

if ($user['kyc_status'] === 'Approved') {
    ciq_error('already_approved', 'KYC is already approved on this account', 409);
}

$body = ciq_json_body();

$firstName = trim((string)($body['first_name'] ?? ''));
$lastName  = trim((string)($body['last_name']  ?? ''));
$phone     = trim((string)($body['phone']      ?? ''));
$dob       = trim((string)($body['dob']        ?? ''));
$address   = trim((string)($body['address']    ?? ''));
$city      = trim((string)($body['city']       ?? ''));
$country   = trim((string)($body['country']    ?? ''));

if ($firstName === '') ciq_error('bad_request', 'first_name is required', 400);
if ($lastName  === '') ciq_error('bad_request', 'last_name is required',  400);
if ($phone     === '') ciq_error('bad_request', 'phone is required',      400);
if ($address   === '') ciq_error('bad_request', 'address is required',    400);
if ($city      === '') ciq_error('bad_request', 'city is required',       400);
if ($country   === '') ciq_error('bad_request', 'country is required',    400);

$pdo = Db::pdo();
$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->prepare(
    'UPDATE users
        SET kyc_first_name = :fn,
            kyc_last_name  = :ln,
            kyc_dob        = :dob,
            kyc_address    = :addr,
            kyc_city       = :city,
            kyc_country    = :country,
            phone          = :phone,
            updated_at     = :now
      WHERE id = :id'
)->execute([
    ':fn'      => $firstName,
    ':ln'      => $lastName,
    ':dob'     => $dob ?: null,
    ':addr'    => $address,
    ':city'    => $city,
    ':country' => $country,
    ':phone'   => $phone,
    ':now'     => $now,
    ':id'      => $user['id'],
]);

ciq_json(['ok' => true]);
