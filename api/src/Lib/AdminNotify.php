<?php
declare(strict_types=1);

namespace CIQ\Lib;

use CIQ\Db;
use CIQ\Ulid;

/**
 * Fan-out helper for admin-side notifications.
 */
final class AdminNotify
{
    public static function emitForUser(string $userId, string $kind, string $title, ?string $body, ?string $linkKind = null, ?string $linkId = null): void
    {
        $pdo = Db::pdo();

        $u = $pdo->prepare(
            'SELECT u.agent_id, a.office_id AS agent_office, a.team_id AS agent_team
               FROM users u
               LEFT JOIN admins a ON a.id = u.agent_id
              WHERE u.id = :id LIMIT 1'
        );
        $u->execute([':id' => $userId]);
        $row = $u->fetch();
        $agentId    = $row['agent_id']     ?? null;
        $officeId   = $row['agent_office'] ?? null;
        $teamId     = $row['agent_team']   ?? null;

        $audience = [];

        $sa = $pdo->query("SELECT id FROM admins WHERE role = 'Super Admin' AND status = 'Active'");
        foreach ($sa->fetchAll() as $r) {
            $audience[$r['id']] = true;
        }

        if ($officeId !== null) {
            $om = $pdo->prepare(
                "SELECT id FROM admins
                  WHERE role = 'Office Manager' AND office_id = :oid AND status = 'Active'"
            );
            $om->execute([':oid' => $officeId]);
            foreach ($om->fetchAll() as $r) {
                $audience[$r['id']] = true;
            }
        }

        if ($teamId !== null) {
            $tl = $pdo->prepare(
                "SELECT id FROM admins
                  WHERE role = 'Team Leader' AND team_id = :tid AND status = 'Active'"
            );
            $tl->execute([':tid' => $teamId]);
            foreach ($tl->fetchAll() as $r) {
                $audience[$r['id']] = true;
            }
        }

        if ($agentId !== null) {
            $audience[$agentId] = true;
        }

        if ($audience === []) {
            return;
        }

        self::insertRows(array_keys($audience), $kind, $title, $body, $userId, $linkKind, $linkId);
    }

    /** Notify every active Super Admin (signup queue, platform alerts). */
    public static function emitToSuperAdmins(string $kind, string $title, ?string $body, ?string $linkKind = null, ?string $linkId = null): void
    {
        $pdo = Db::pdo();
        $sa = $pdo->query("SELECT id FROM admins WHERE role = 'Super Admin' AND status = 'Active'");
        $ids = array_column($sa->fetchAll(), 'id');
        if ($ids === []) {
            return;
        }
        self::insertRows($ids, $kind, $title, $body, null, $linkKind, $linkId);
    }

    /**
     * @param list<string> $adminIds
     */
    private static function insertRows(
        array $adminIds,
        string $kind,
        string $title,
        ?string $body,
        ?string $linkUserId,
        ?string $linkKind,
        ?string $linkId
    ): void {
        $pdo = Db::pdo();
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $ins = $pdo->prepare(
            'INSERT INTO admin_notifications
                (id, admin_id, kind, title, body,
                 link_user_id, link_kind, link_id,
                 read_at, created_at)
             VALUES
                (:id, :admin, :kind, :title, :body,
                 :luid, :lkind, :lid,
                 NULL, :now)'
        );
        foreach ($adminIds as $adminId) {
            $ins->execute([
                ':id'    => Ulid::generate(),
                ':admin' => $adminId,
                ':kind'  => $kind,
                ':title' => $title,
                ':body'  => $body,
                ':luid'  => $linkUserId,
                ':lkind' => $linkKind,
                ':lid'   => $linkId,
                ':now'   => $now,
            ]);
        }
    }
}
