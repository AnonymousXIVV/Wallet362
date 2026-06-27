<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/{id}/assign
 *
 * Sets the assignment of a single person row (unified leads/users table).
 * Hierarchy is enforced server-side:
 *   - Specifying agent_id auto-fills its team_id and office_id.
 *   - Specifying assigned_team_id (without agent) auto-fills office_id.
 *   - Pass null (or omit) to clear the level explicitly.
 *
 * Per-role rules (in addition to standard silo on the *current* row):
 *   Super Admin    — any target
 *   Office Manager — target office must be own office (or null to unassign)
 *   Team Leader    — target team must be own team   (or null to unassign)
 *   Agent          — 403
 *
 * Body (JSON):
 *   assigned_office_id  string|null   optional
 *   assigned_team_id    string|null   optional
 *   assigned_agent_id   string|null   optional   (alias: agent_id)
 *
 * 200 → { lead: {...} }
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$leadId = (string)($_GET['lead_id'] ?? '');
if ($leadId === '') ciq_error('bad_request', 'lead id is required', 400);

$actor = AuthGuard::requireAdmin();
$role  = $actor['role'];

$pdo = Db::pdo();

$st = $pdo->prepare('SELECT * FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found or has been deleted', 404);

if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('forbidden', 'lead is outside your scope', 403);
}

$body = ciq_json_body();

$has = function (string $k) use ($body): bool { return array_key_exists($k, $body); };
$nullable = function ($v): ?string {
    if ($v === null) return null;
    if (!is_string($v)) return null;
    $v = trim($v);
    return $v === '' ? null : $v;
};

$targetOffice = $has('assigned_office_id') ? $nullable($body['assigned_office_id']) : $lead['assigned_office_id'];
$targetTeam   = $has('assigned_team_id')   ? $nullable($body['assigned_team_id'])   : $lead['assigned_team_id'];
// Accept either key from the frontend.
if ($has('agent_id')) {
    $targetAgent = $nullable($body['agent_id']);
} elseif ($has('assigned_agent_id')) {
    $targetAgent = $nullable($body['assigned_agent_id']);
} else {
    $targetAgent = $lead['agent_id'];
}

if ($targetAgent !== null) {
    $a = $pdo->prepare('SELECT id, office_id, team_id FROM admins WHERE id = :id LIMIT 1');
    $a->execute([':id' => $targetAgent]);
    $row = $a->fetch();
    if (!$row) ciq_error('not_found', 'agent not found', 404);
    $targetOffice = $row['office_id'];
    $targetTeam   = $row['team_id'];
} elseif ($targetTeam !== null) {
    $t = $pdo->prepare('SELECT id, office_id FROM teams WHERE id = :id LIMIT 1');
    $t->execute([':id' => $targetTeam]);
    $row = $t->fetch();
    if (!$row) ciq_error('not_found', 'team not found', 404);
    $targetOffice = $row['office_id'];
} elseif ($targetOffice !== null) {
    $o = $pdo->prepare('SELECT 1 FROM offices WHERE id = :id LIMIT 1');
    $o->execute([':id' => $targetOffice]);
    if (!$o->fetchColumn()) ciq_error('not_found', 'office not found', 404);
}

if ($role === 'Office Manager') {
    if ($targetOffice !== null && $targetOffice !== $actor['office_id']) {
        ciq_error('forbidden', 'cannot assign leads outside your office', 403);
    }
} elseif ($role === 'Team Leader') {
    if ($targetTeam !== null && $targetTeam !== $actor['team_id']) {
        ciq_error('forbidden', 'cannot assign leads outside your team', 403);
    }
    if ($targetOffice !== null && $targetOffice !== $actor['office_id']) {
        ciq_error('forbidden', 'cannot assign leads outside your office', 403);
    }
} elseif ($role === 'Agent') {
    if ($targetAgent !== $actor['id']) {
        ciq_error('forbidden', 'agents may only assign leads to themselves', 403);
    }
}

$now = gmdate('Y-m-d\TH:i:s\Z');

$pdo->beginTransaction();
try {
    $pdo->prepare(
        'UPDATE users
            SET assigned_office_id = :aoid,
                assigned_team_id   = :atid,
                agent_id           = :aaid,
                assigned_by        = :aby,
                updated_at         = :ts
          WHERE id = :id'
    )->execute([
        ':aoid' => $targetOffice,
        ':atid' => $targetTeam,
        ':aaid' => $targetAgent,
        ':aby'  => $actor['name'],
        ':ts'   => $now,
        ':id'   => $leadId,
    ]);

    AuditLog::record([
        'action'         => 'admin.lead_assign',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'before'         => [
            'office' => $lead['assigned_office_id'],
            'team'   => $lead['assigned_team_id'],
            'agent'  => $lead['agent_id'],
        ],
        'after'          => [
            'office' => $targetOffice,
            'team'   => $targetTeam,
            'agent'  => $targetAgent,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
