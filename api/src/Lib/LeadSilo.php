<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Lead-row visibility / mutation rules per admin role.
 *
 * Centralised so every leads endpoint applies the silo identically — there
 * is no "forgot the silo on the new endpoint" failure mode possible.
 *
 * Visibility (for list / read / update / soft-delete):
 *   Super Admin    — every lead (incl. unassigned pool)
 *   Office Manager — leads where assigned_office_id = own office
 *                    OR assigned to an agent in own office
 *   Team Leader    — leads where assigned_team_id = own team
 *                    OR assigned to an agent in own team
 *   Agent          — leads where assigned_agent_id = self
 *
 * The OM/TL conditions OR the assigned_*_id column with the agent-derived
 * scope so leads sitting at office/team level (no agent yet) still appear
 * for the manager who owns that office/team.
 */
final class LeadSilo
{
    /**
     * Returns ['sql' => 'l.id IN (…)' or '1=1', 'params' => [':k' => v]]
     *
     * The returned SQL fragment is meant to be appended to a WHERE clause
     * with " AND ". Caller alias for the leads table must be `l`.
     *
     * @param  array<string,mixed> $actor  output of AuthGuard::requireAdmin()
     * @return array{sql:string, params:array<string,string>}
     */
    public static function whereForList(array $actor): array
    {
        $role     = $actor['role'];
        $adminId  = $actor['id'];
        $officeId = $actor['office_id'] ?? null;
        $teamId   = $actor['team_id']   ?? null;

        switch ($role) {
            case 'Super Admin':
                return ['sql' => '1=1', 'params' => []];

            case 'Office Manager':
                if ($officeId === null) {
                    // Defensive: the route should have already 403ed.
                    return ['sql' => '1=0', 'params' => []];
                }
                return [
                    'sql' => '(
                        l.assigned_office_id = :silo_office
                        OR l.agent_id IN (SELECT id FROM admins WHERE office_id = :silo_office)
                    )',
                    'params' => [':silo_office' => $officeId],
                ];

            case 'Team Leader':
                if ($teamId === null) {
                    return ['sql' => '1=0', 'params' => []];
                }
                return [
                    'sql' => '(
                        l.assigned_team_id = :silo_team
                        OR l.agent_id IN (SELECT id FROM admins WHERE team_id = :silo_team)
                    )',
                    'params' => [':silo_team' => $teamId],
                ];

            case 'Agent':
                return [
                    'sql'    => 'l.agent_id = :silo_agent',
                    'params' => [':silo_agent' => $adminId],
                ];

            default:
                return ['sql' => '1=0', 'params' => []];
        }
    }

    /**
     * True if the actor is allowed to see / mutate this single lead row.
     * Use after fetching a lead by id to enforce the silo before applying
     * a write. Reads the same columns the silo SQL filters on.
     *
     * @param  array<string,mixed> $actor
     * @param  array<string,mixed> $lead   row from leads (must contain assigned_* columns)
     */
    public static function canAccess(array $actor, array $lead): bool
    {
        $role = $actor['role'];

        switch ($role) {
            case 'Super Admin':
                return true;

            case 'Office Manager':
                $officeId = $actor['office_id'] ?? null;
                if ($officeId === null) return false;
                if (($lead['assigned_office_id'] ?? null) === $officeId) return true;
                // If the lead is assigned to an agent, check that agent's office.
                if (!empty($lead['agent_id'])) {
                    return self::adminOfficeMatches((string)$lead['agent_id'], $officeId);
                }
                return false;

            case 'Team Leader':
                $teamId = $actor['team_id'] ?? null;
                if ($teamId === null) return false;
                if (($lead['assigned_team_id'] ?? null) === $teamId) return true;
                if (!empty($lead['agent_id'])) {
                    return self::adminTeamMatches((string)$lead['agent_id'], $teamId);
                }
                return false;

            case 'Agent':
                return ($lead['agent_id'] ?? null) === $actor['id'];

            default:
                return false;
        }
    }

    private static function adminOfficeMatches(string $adminId, string $officeId): bool
    {
        $stmt = \CIQ\Db::pdo()->prepare(
            'SELECT 1 FROM admins WHERE id = :id AND office_id = :oid LIMIT 1'
        );
        $stmt->execute([':id' => $adminId, ':oid' => $officeId]);
        return (bool)$stmt->fetchColumn();
    }

    private static function adminTeamMatches(string $adminId, string $teamId): bool
    {
        $stmt = \CIQ\Db::pdo()->prepare(
            'SELECT 1 FROM admins WHERE id = :id AND team_id = :tid LIMIT 1'
        );
        $stmt->execute([':id' => $adminId, ':tid' => $teamId]);
        return (bool)$stmt->fetchColumn();
    }
}
