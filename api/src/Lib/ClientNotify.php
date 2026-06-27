<?php
declare(strict_types=1);

namespace CIQ\Lib;

use CIQ\Db;
use CIQ\Ulid;

/**
 * Push a system-generated notification directly to a client's inbox.
 *
 * Used for automated transaction status updates (deposit confirmed/failed,
 * withdrawal processed/rejected) where no admin actor is involved.
 * Unlike AdminNotify, this writes to the client-facing `notifications` table
 * with log_id = NULL (no admin compose-log entry needed).
 */
final class ClientNotify
{
    /**
     * @param string $userId  Target client user ID.
     * @param string $kind    One of: transaction, security, system, info, warning, blocked, failed.
     * @param string $message Notification body shown to the client.
     */
    public static function emit(string $userId, string $kind, string $message): void
    {
        $pdo = Db::pdo();
        $pdo->prepare(
            'INSERT INTO notifications
                 (id, user_id, kind, message, log_id, read_at, created_at)
             VALUES
                 (:id, :uid, :kind, :msg, NULL, NULL, :now)'
        )->execute([
            ':id'   => Ulid::generate(),
            ':uid'  => $userId,
            ':kind' => $kind,
            ':msg'  => $message,
            ':now'  => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }
}
