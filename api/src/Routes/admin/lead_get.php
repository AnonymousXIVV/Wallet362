<?php
declare(strict_types=1);

/**
 * GET /api/admin/leads/{id}
 *
 * Returns a single person row (the unified leads/users record), silo-checked.
 * Body shape matches the list endpoint and the response builder used by
 * lead_create / lead_update / lead_assign.
 *
 * 200 → { lead: {...} }
 * 404 → not found / outside silo
 */

use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$leadId = (string)($_GET['lead_id'] ?? '');
if ($leadId === '') ciq_error('bad_request', 'lead id is required', 400);

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$st = $pdo->prepare(
    'SELECT id, agent_id, assigned_office_id, assigned_team_id
       FROM users WHERE id = :id LIMIT 1'
);
$st->execute([':id' => $leadId]);
$lead = $st->fetch();
if (!$lead) ciq_error('not_found', 'lead not found', 404);

if (!LeadSilo::canAccess($actor, $lead)) {
    ciq_error('not_found', 'lead not found', 404);   // hide existence
}

require __DIR__ . '/_lead_response.php';
ciq_lead_response($pdo, $leadId);
