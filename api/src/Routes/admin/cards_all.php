<?php
declare(strict_types=1);

/**
 * GET /api/admin/cards
 *
 * Returns all card rows visible to the acting admin, joined with the
 * cardholder's name and email from the users table.
 *
 * Scoping mirrors the user-visibility rules in UserAcl:
 *   Super Admin    — all cards
 *   Office Manager — cards for users whose assigned agent is in this OM's office
 *   Team Leader    — cards for users whose assigned agent is in this TL's team
 *   Agent          — cards for users assigned to this agent
 *
 * Authorization: any staff role.
 *
 * 200: { cards: [ { id, user_id, user_name, user_email, type, status,
 *                   issued_at, issued_by, limits, has_pin } ] }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if (!in_array($actor['role'], ['Super Admin', 'Office Manager', 'Team Leader', 'Agent'], true)) {
    ciq_error('forbidden', 'staff access required', 403);
}

$pdo = Db::pdo();

switch ($actor['role']) {
    case 'Super Admin':
        $stmt = $pdo->prepare(
            'SELECT c.id, c.user_id, u.name AS user_name, u.email AS user_email,
                    c.type, c.status, c.issued_at, c.issued_by, c.limits_json, c.pin_hash,
                    c.pan, c.cvv, c.expiry_month, c.expiry_year
               FROM cards c
               JOIN users u ON u.id = c.user_id
              ORDER BY c.issued_at DESC'
        );
        $stmt->execute();
        break;

    case 'Office Manager':
        $stmt = $pdo->prepare(
            'SELECT c.id, c.user_id, u.name AS user_name, u.email AS user_email,
                    c.type, c.status, c.issued_at, c.issued_by, c.limits_json, c.pin_hash,
                    c.pan, c.cvv, c.expiry_month, c.expiry_year
               FROM cards c
               JOIN users u ON u.id = c.user_id
               JOIN admins a ON a.id = u.agent_id
              WHERE a.office_id = :scope
              ORDER BY c.issued_at DESC'
        );
        $stmt->execute([':scope' => (string)($actor['office_id'] ?? '')]);
        break;

    case 'Team Leader':
        $stmt = $pdo->prepare(
            'SELECT c.id, c.user_id, u.name AS user_name, u.email AS user_email,
                    c.type, c.status, c.issued_at, c.issued_by, c.limits_json, c.pin_hash,
                    c.pan, c.cvv, c.expiry_month, c.expiry_year
               FROM cards c
               JOIN users u ON u.id = c.user_id
               JOIN admins a ON a.id = u.agent_id
              WHERE a.team_id = :scope
              ORDER BY c.issued_at DESC'
        );
        $stmt->execute([':scope' => (string)($actor['team_id'] ?? '')]);
        break;

    case 'Agent':
    default:
        $stmt = $pdo->prepare(
            'SELECT c.id, c.user_id, u.name AS user_name, u.email AS user_email,
                    c.type, c.status, c.issued_at, c.issued_by, c.limits_json, c.pin_hash,
                    c.pan, c.cvv, c.expiry_month, c.expiry_year
               FROM cards c
               JOIN users u ON u.id = c.user_id
              WHERE u.agent_id = :scope
              ORDER BY c.issued_at DESC'
        );
        $stmt->execute([':scope' => (string)$actor['id']]);
        break;
}

$rows = $stmt->fetchAll();

$cards = array_map(static function (array $row): array {
    $limits = null;
    if (!empty($row['limits_json'])) {
        $decoded = json_decode((string)$row['limits_json'], true);
        if (is_array($decoded)) {
            $limits = $decoded;
        }
    }
    return [
        'id'           => $row['id'],
        'user_id'      => $row['user_id'],
        'user_name'    => $row['user_name'],
        'user_email'   => $row['user_email'],
        'type'         => $row['type'],
        'status'       => $row['status'],
        'issued_at'    => $row['issued_at'],
        'issued_by'    => $row['issued_by'],
        'limits'       => $limits,
        'has_pin'      => !empty($row['pin_hash']),
        'pan'          => $row['pan'] ?: null,
        'cvv'          => $row['cvv'] ?: null,
        'expiry_month' => $row['expiry_month'] ? (int)$row['expiry_month'] : null,
        'expiry_year'  => $row['expiry_year']  ? (int)$row['expiry_year']  : null,
    ];
}, $rows);

ciq_json(['cards' => $cards]);
