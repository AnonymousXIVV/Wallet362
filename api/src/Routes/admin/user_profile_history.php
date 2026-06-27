<?php
declare(strict_types=1);

/**
 * GET /api/admin/users/{id}/profile-history
 *
 * Returns the audit trail of all self-service profile changes made by the
 * client (name, email, phone, password, avatar, KYC) plus any admin-initiated
 * changes affecting that user. Visible to all admin roles.
 *
 * 200: { entries: [ { id, action, before, after, ip, created_at } ... ], total }
 */

use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$userId = (string)($_GET['user_id'] ?? '');
if ($userId === '') ciq_error('bad_request', 'user_id is required', 400);

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

// Silo check: verify this user is visible to the requesting admin.
$st = $pdo->prepare('SELECT id, agent_id, assigned_office_id, assigned_team_id FROM users WHERE id = :id LIMIT 1');
$st->execute([':id' => $userId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'user not found', 404);
if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('not_found', 'user not found', 404);
}

$limit  = min((int)($_GET['limit'] ?? 50), 200);
$offset = max((int)($_GET['offset'] ?? 0), 0);

// Client self-service actions + admin actions targeting this user.
$clientActions = [
    'client.profile_update',
    'client.email_change',
    'client.password_change',
    'client.avatar_upload',
    'client.kyc_submit',
];
$placeholders = implode(',', array_fill(0, count($clientActions), '?'));

$countStmt = $pdo->prepare(
    "SELECT COUNT(*) FROM audit_log
      WHERE target_user_id = ?
        AND (actor_admin_id IS NOT NULL OR action IN ($placeholders))"
);
$countStmt->execute(array_merge([$userId], $clientActions));
$total = (int)$countStmt->fetchColumn();

$stmt = $pdo->prepare(
    "SELECT al.id, al.action, al.actor_admin_id, al.actor_role,
            adm.name AS actor_admin_name,
            al.before_json, al.after_json, al.ip, al.created_at
       FROM audit_log al
       LEFT JOIN admins adm ON adm.id = al.actor_admin_id
      WHERE al.target_user_id = ?
        AND (al.actor_admin_id IS NOT NULL OR al.action IN ($placeholders))
      ORDER BY al.created_at DESC
      LIMIT ? OFFSET ?"
);
$stmt->execute(array_merge([$userId], $clientActions, [$limit, $offset]));
$rows = $stmt->fetchAll();

$entries = array_map(function (array $row) {
    $before = $row['before_json'] ? json_decode($row['before_json'], true) : null;
    $after  = $row['after_json']  ? json_decode($row['after_json'],  true) : null;
    return [
        'id'               => $row['id'],
        'action'           => $row['action'],
        'actor_admin_id'   => $row['actor_admin_id'],
        'actor_admin_name' => $row['actor_admin_name'],
        'actor_role'       => $row['actor_role'],
        'before'           => $before,
        'after'            => $after,
        'ip'               => $row['ip'],
        'created_at'       => $row['created_at'],
    ];
}, $rows);

ciq_json(['entries' => $entries, 'total' => $total, 'limit' => $limit, 'offset' => $offset]);
