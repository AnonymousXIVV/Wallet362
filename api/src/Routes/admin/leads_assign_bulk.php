<?php
declare(strict_types=1);

/**
 * POST /api/admin/leads/assign-bulk
 *
 * Reassigns up to 500 leads to a single (office, team, agent) target in one
 * transaction. Backs the SuperAdminPanel's "bulk assign" + "shuffle" UIs.
 *
 * Per-lead silo + per-target authorization rules mirror lead_assign.php:
 *   - Each lead must be inside the caller's silo (otherwise it's skipped).
 *   - The target office/team must be inside the caller's scope (else 403).
 *
 * Body:
 *   lead_ids:           [string, ...]      required, 1..500 entries
 *   assigned_office_id: string|null        optional, default keep
 *   assigned_team_id:   string|null        optional, default keep
 *   assigned_agent_id:  string|null        optional, default keep
 *
 * 200 → { updated: N, skipped: M, errors: [{lead_id, message}, ...] }
 *
 * Note: when `assigned_agent_id` is supplied, every lead lands on the same
 * agent. The "shuffle / round-robin" behaviour from the UI is implemented
 * client-side — for a true round-robin, the UI sends one POST per (lead, agent)
 * pair (or breaks it into per-agent batches).
 */

use CIQ\AuditLog;
use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
if ($actor['role'] === 'Agent') {
    ciq_error('forbidden', 'agents may not bulk-reassign leads', 403);
}

$body    = ciq_json_body();
$leadIds = $body['lead_ids'] ?? null;
if (!is_array($leadIds))      ciq_error('bad_request', 'lead_ids must be an array', 400);
if (count($leadIds) === 0)    ciq_error('bad_request', 'lead_ids array is empty', 400);
if (count($leadIds) > 500)    ciq_error('bad_request', 'cannot bulk-assign more than 500 leads at once', 400);

$has = function (string $k) use ($body): bool { return array_key_exists($k, $body); };
$nullable = function ($v): ?string {
    if ($v === null) return null;
    if (!is_string($v)) return null;
    $v = trim($v);
    return $v === '' ? null : $v;
};

$role = $actor['role'];
$pdo  = Db::pdo();

// --- Resolve target hierarchy once (target is the same for all rows) -------
$targetOffice = $has('assigned_office_id') ? $nullable($body['assigned_office_id']) : null;
$targetTeam   = $has('assigned_team_id')   ? $nullable($body['assigned_team_id'])   : null;
$targetAgent  = $has('assigned_agent_id')  ? $nullable($body['assigned_agent_id'])  : null;
$keepCurrent  = !$has('assigned_office_id') && !$has('assigned_team_id') && !$has('assigned_agent_id');

if ($keepCurrent) {
    ciq_error('bad_request', 'at least one of assigned_office_id/team_id/agent_id must be supplied', 400);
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
}

// --- Per-lead loop ----------------------------------------------------------
$now      = gmdate('Y-m-d\TH:i:s\Z');
$updated  = 0;
$errors   = [];

$selectLead = $pdo->prepare('SELECT * FROM users WHERE id = :id AND deleted_at IS NULL LIMIT 1');
$updateLead = $pdo->prepare(
    'UPDATE users
        SET assigned_office_id = :aoid,
            assigned_team_id   = :atid,
            agent_id           = :aaid,
            assigned_by        = :aby,
            updated_at         = :ts
      WHERE id = :id'
);

$pdo->beginTransaction();
try {
    foreach ($leadIds as $lid) {
        if (!is_string($lid) || $lid === '') {
            $errors[] = ['lead_id' => (string)$lid, 'message' => 'invalid lead id'];
            continue;
        }
        $selectLead->execute([':id' => $lid]);
        $lead = $selectLead->fetch();
        if (!$lead) {
            $errors[] = ['lead_id' => $lid, 'message' => 'not found or deleted'];
            continue;
        }
        if (!LeadSilo::canAccess($actor, $lead)) {
            $errors[] = ['lead_id' => $lid, 'message' => 'outside your scope'];
            continue;
        }

        $updateLead->execute([
            ':aoid' => $targetOffice,
            ':atid' => $targetTeam,
            ':aaid' => $targetAgent,
            ':aby'  => $actor['name'],
            ':ts'   => $now,
            ':id'   => $lid,
        ]);
        $updated++;
    }

    AuditLog::record([
        'action'         => 'admin.leads_assign_bulk',
        'actor_admin_id' => $actor['id'],
        'actor_role'     => $role,
        'after'          => [
            'submitted' => count($leadIds),
            'updated'   => $updated,
            'skipped'   => count($errors),
            'office'    => $targetOffice,
            'team'      => $targetTeam,
            'agent'     => $targetAgent,
        ],
    ]);

    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}

ciq_json([
    'updated' => $updated,
    'skipped' => count($errors),
    'errors'  => $errors,
]);
