<?php
declare(strict_types=1);

namespace CIQ;

/**
 * Append-only audit log writer. Never updates, never deletes — every
 * meaningful admin action gets one row here.
 */
final class AuditLog
{
    /**
     * @param array{
     *   action:           string,
     *   actor_admin_id?:  ?string,
     *   actor_role?:      ?string,
     *   target_user_id?:  ?string,
     *   target_admin_id?: ?string,
     *   before?:          mixed,
     *   after?:           mixed,
     * } $entry
     */
    public static function record(array $entry): void
    {
        $stmt = Db::pdo()->prepare(
            'INSERT INTO audit_log (
                id, actor_admin_id, actor_role, target_user_id, target_admin_id,
                action, before_json, after_json, ip, user_agent, created_at
             ) VALUES (
                :id, :actor_admin_id, :actor_role, :target_user_id, :target_admin_id,
                :action, :before_json, :after_json, :ip, :user_agent, :created_at
             )'
        );

        $stmt->execute([
            ':id'              => Ulid::generate(),
            ':actor_admin_id'  => $entry['actor_admin_id']  ?? null,
            ':actor_role'      => $entry['actor_role']      ?? null,
            ':target_user_id'  => $entry['target_user_id']  ?? null,
            ':target_admin_id' => $entry['target_admin_id'] ?? null,
            ':action'          => $entry['action'],
            ':before_json'     => isset($entry['before']) ? json_encode($entry['before'], JSON_UNESCAPED_SLASHES) : null,
            ':after_json'      => isset($entry['after'])  ? json_encode($entry['after'],  JSON_UNESCAPED_SLASHES) : null,
            ':ip'              => $_SERVER['REMOTE_ADDR']     ?? null,
            ':user_agent'      => $_SERVER['HTTP_USER_AGENT'] ?? null,
            ':created_at'      => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }
}
