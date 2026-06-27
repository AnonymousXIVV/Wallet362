<?php
declare(strict_types=1);

namespace CIQ\Lib;

use CIQ\Db;

/**
 * Helper for "can this admin see/touch this client?" checks.
 *
 * The visibility rules mirror users_list.php and balance_inject.php:
 *   Super Admin    — every user
 *   Office Manager — users whose assigned agent is in this OM's office
 *   Team Leader    — users whose assigned agent is in this TL's team
 *   Agent          — only users where users.agent_id = self
 *
 * Centralised so messages / withdrawals / KYC reviewer routes can't drift.
 */
final class UserAcl
{
    /**
     * Returns the user row if the actor is allowed to see them, or null
     * otherwise. Caller treats null as a 404 / 403 depending on context.
     *
     * @param  array<string,mixed> $actor   output of AuthGuard::requireAdmin()
     * @return array<string,mixed>|null
     */
    public static function fetchVisibleUser(array $actor, string $userId): ?array
    {
        $pdo = Db::pdo();
        $stmt = $pdo->prepare(
            'SELECT id, name, email, phone, country, kyc_status, status,
                    agent_id, assigned_office_id, assigned_team_id,
                    created_at, updated_at
               FROM users
              WHERE id = :id
              LIMIT 1'
        );
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();
        if (!$user) {
            return null;
        }
        if (!self::canSee($actor, $user)) {
            return null;
        }
        return $user;
    }

    /**
     * Bare visibility check on an already-fetched user row.
     *
     * @param  array<string,mixed> $actor
     * @param  array<string,mixed> $user   row from users (must have agent_id)
     */
    public static function canSee(array $actor, array $user): bool
    {
        switch ($actor['role']) {
            case 'Super Admin':
                return true;

            case 'Office Manager':
                $officeId = $actor['office_id'] ?? null;
                if ($officeId === null) return false;
                $agentId = $user['agent_id'] ?? null;
                // Lead assigned directly to this office but not yet to an agent
                if ($agentId === null) {
                    return ($user['assigned_office_id'] ?? null) === $officeId;
                }
                return self::adminOfficeMatches((string)$agentId, (string)$officeId);

            case 'Team Leader':
                $teamId = $actor['team_id'] ?? null;
                if ($teamId === null) return false;
                $agentId = $user['agent_id'] ?? null;
                // Lead assigned directly to this team but not yet to an agent
                if ($agentId === null) {
                    return ($user['assigned_team_id'] ?? null) === $teamId;
                }
                return self::adminTeamMatches((string)$agentId, (string)$teamId);

            case 'Agent':
                return ($user['agent_id'] ?? null) === ($actor['id'] ?? null);

            default:
                return false;
        }
    }

    private static function adminOfficeMatches(string $adminId, string $officeId): bool
    {
        $stmt = Db::pdo()->prepare(
            'SELECT 1 FROM admins WHERE id = :id AND office_id = :oid LIMIT 1'
        );
        $stmt->execute([':id' => $adminId, ':oid' => $officeId]);
        return (bool)$stmt->fetchColumn();
    }

    private static function adminTeamMatches(string $adminId, string $teamId): bool
    {
        $stmt = Db::pdo()->prepare(
            'SELECT 1 FROM admins WHERE id = :id AND team_id = :tid LIMIT 1'
        );
        $stmt->execute([':id' => $adminId, ':tid' => $teamId]);
        return (bool)$stmt->fetchColumn();
    }
}
