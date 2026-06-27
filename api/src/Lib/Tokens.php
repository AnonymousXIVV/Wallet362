<?php
declare(strict_types=1);

namespace CIQ\Lib;

use CIQ\Db;
use CIQ\Password;
use CIQ\Ulid;

/**
 * One-shot, single-use token issuance + redemption.
 *
 * Public token format:  <selector>.<verifier>
 *   selector  — 16 chars, indexed (lookup key, OK to log)
 *   verifier  — 32 chars, hashed before storage (proof; never logged)
 *
 * Used for:
 *   - password_reset      (user_id bound)
 *   - email_verify        (user_id bound; payload may include new_email)
 *   - lead_activate       (lead_id bound; user_id added on convert)
 */
final class Tokens
{
    public const KIND_PASSWORD_RESET = 'password_reset';
    public const KIND_EMAIL_VERIFY   = 'email_verify';
    public const KIND_LEAD_ACTIVATE  = 'lead_activate';

    private const SELECTOR_LEN_BYTES = 8;   // 16 hex chars
    private const VERIFIER_LEN_BYTES = 16;  // 32 hex chars

    /**
     * Issue a token. Returns [public_token, row_id]. Caller is responsible
     * for delivering the public token (email link, admin-share URL, etc.).
     *
     * @param array{user_id?:?string, lead_id?:?string, payload?:?array<string,mixed>, created_by_admin?:?string} $bind
     */
    public static function issue(string $kind, int $ttlSeconds, array $bind = []): array
    {
        $selector = bin2hex(random_bytes(self::SELECTOR_LEN_BYTES));
        $verifier = bin2hex(random_bytes(self::VERIFIER_LEN_BYTES));

        $rowId = Ulid::generate();
        $now   = gmdate('Y-m-d\TH:i:s\Z');
        $exp   = gmdate('Y-m-d\TH:i:s\Z', time() + $ttlSeconds);

        Db::pdo()->prepare(
            'INSERT INTO one_shot_tokens
                (id, kind, selector, verifier_hash, user_id, lead_id, payload_json,
                 expires_at, used_at, created_at, created_by_admin)
             VALUES
                (:id, :kind, :sel, :vhash, :uid, :lid, :pay,
                 :exp, NULL, :now, :by)'
        )->execute([
            ':id'    => $rowId,
            ':kind'  => $kind,
            ':sel'   => $selector,
            ':vhash' => Password::hash($verifier),
            ':uid'   => $bind['user_id'] ?? null,
            ':lid'   => $bind['lead_id'] ?? null,
            ':pay'   => isset($bind['payload']) ? json_encode($bind['payload'], JSON_UNESCAPED_SLASHES) : null,
            ':exp'   => $exp,
            ':now'   => $now,
            ':by'    => $bind['created_by_admin'] ?? null,
        ]);

        return ["$selector.$verifier", $rowId];
    }

    /**
     * Redeem a public token. Returns the row (with payload decoded) on success
     * and atomically marks it used. Returns null on any failure (not found,
     * expired, already used, verifier mismatch).
     *
     * @return array<string,mixed>|null
     */
    public static function redeem(string $kind, string $publicToken): ?array
    {
        $parts = explode('.', $publicToken, 2);
        if (count($parts) !== 2) return null;
        [$selector, $verifier] = $parts;
        if (strlen($selector) !== self::SELECTOR_LEN_BYTES * 2) return null;

        $pdo = Db::pdo();
        $stmt = $pdo->prepare(
            'SELECT id, kind, verifier_hash, user_id, lead_id, payload_json,
                    expires_at, used_at, created_at
               FROM one_shot_tokens
              WHERE selector = :sel
              LIMIT 1'
        );
        $stmt->execute([':sel' => $selector]);
        $row = $stmt->fetch();
        if (!$row) return null;

        if ($row['kind'] !== $kind) return null;
        if ($row['used_at'] !== null) return null;
        if ($row['expires_at'] < gmdate('Y-m-d\TH:i:s\Z')) return null;
        if (!Password::verify($verifier, (string)$row['verifier_hash'])) return null;

        // Mark used. Race-safe: only stamp if still NULL.
        $upd = $pdo->prepare(
            "UPDATE one_shot_tokens SET used_at = :now
              WHERE id = :id AND used_at IS NULL"
        );
        $upd->execute([':now' => gmdate('Y-m-d\TH:i:s\Z'), ':id' => $row['id']]);
        if ($upd->rowCount() !== 1) return null;

        $row['payload'] = $row['payload_json'] !== null ? json_decode((string)$row['payload_json'], true) : null;
        unset($row['payload_json']);
        return $row;
    }

    /**
     * Invalidate every outstanding token of a given kind for a user. Used by
     * password-reset on success (so a leaked older link can't be redeemed)
     * and by email-change confirmation.
     */
    public static function revokeAllForUser(string $kind, string $userId): void
    {
        Db::pdo()->prepare(
            "UPDATE one_shot_tokens
                SET used_at = COALESCE(used_at, :now)
              WHERE kind = :k AND user_id = :uid"
        )->execute([
            ':k'   => $kind,
            ':uid' => $userId,
            ':now' => gmdate('Y-m-d\TH:i:s\Z'),
        ]);
    }
}
