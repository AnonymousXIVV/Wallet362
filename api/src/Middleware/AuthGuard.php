<?php
declare(strict_types=1);

namespace CIQ\Middleware;

use CIQ\Db;
use CIQ\Jwt;
use CIQ\Lib\Cookies;

/**
 * JWT guard. Accepts EITHER an Authorization: Bearer header OR an httpOnly
 * cookie (`ciq_client_jwt` / `ciq_admin_jwt`). The cookie path is the new
 * Phase-3 default; the header path is retained for the existing UI bundle
 * and any mobile/server caller.
 *
 *   $admin = AuthGuard::requireAdmin();
 *   $user  = AuthGuard::requireClient();
 *
 * Always re-loads the row from the DB so a token cannot outlive an account
 * being disabled, soft-deleted, or password-rotated. Returns a sanitized
 * profile (no password_hash). The verified JWT payload is exposed under the
 * 'token' key for downstream code that needs claims like jti / office_id.
 *
 * Soft-deleted users (users.deleted_at IS NOT NULL) are treated as
 * non-existent here — they cannot log in and any cached token is invalid.
 */
final class AuthGuard
{
    /** @return array<string,mixed> */
    public static function requireAdmin(): array
    {
        $payload = self::verifiedPayload(Jwt::AUD_ADMIN, Cookies::ADMIN_JWT);

        $stmt = Db::pdo()->prepare(
            'SELECT id, name, email, role, office_id, team_id, status,
                    last_login_at, created_at
               FROM admins
              WHERE id = :id
              LIMIT 1'
        );
        $stmt->execute([':id' => $payload['sub']]);
        $admin = $stmt->fetch();

        if (!$admin) {
            ciq_error('unauthorized', 'account no longer exists', 401);
        }
        if ($admin['status'] !== 'Active') {
            ciq_error('account_disabled', 'this account is not active', 403);
        }

        $admin['token'] = self::tokenMeta($payload);
        return $admin;
    }

    /** @return array<string,mixed> */
    public static function requireClient(): array
    {
        $payload = self::verifiedPayload(Jwt::AUD_CLIENT, Cookies::CLIENT_JWT);

        $stmt = Db::pdo()->prepare(
            'SELECT id, name, email, phone, country, kyc_status, status,
                    agent_id, token_version, email_verified_at, deleted_at,
                    trades_enabled, cards_enabled, avatar_url, created_at, updated_at,
                    password_changed_at
               FROM users
              WHERE id = :id
              LIMIT 1'
        );
        $stmt->execute([':id' => $payload['sub']]);
        $user = $stmt->fetch();

        if (!$user || $user['deleted_at'] !== null) {
            ciq_error('unauthorized', 'account no longer exists', 401);
        }
        if ($user['status'] !== 'Active') {
            ciq_error('account_disabled', 'this account is not active', 403);
        }

        // Per-user token version check (server-side revocation). Tokens issued
        // before migration 0002 carry no `tv` claim and are treated as 0, so
        // they keep working until the user first clicks "Sign out everywhere"
        // — at which point the row's token_version goes to 1 and the old
        // tokens (still claiming tv=0) start failing here.
        $tokenTv = (int)($payload['tv'] ?? 0);
        $userTv  = (int)$user['token_version'];
        if ($tokenTv !== $userTv) {
            ciq_error('unauthorized', 'session has been revoked', 401);
        }

        // token_version + deleted_at are internal fields; don't surface them.
        unset($user['token_version'], $user['deleted_at']);

        // Normalize the per-feature flag ints → booleans for the wire.
        $user['trades_enabled'] = (int)($user['trades_enabled'] ?? 1) === 1;
        $user['cards_enabled']  = (int)($user['cards_enabled']  ?? 1) === 1;

        $user['token'] = self::tokenMeta($payload);
        return $user;
    }

    /**
     * True iff the current request authenticated via a cookie (i.e. CSRF
     * applies). Routers can use this to decide whether to enforce CSRF.
     */
    public static function authedViaCookie(): bool
    {
        return self::extractBearer() === null
            && (isset($_COOKIE[Cookies::CLIENT_JWT]) || isset($_COOKIE[Cookies::ADMIN_JWT]));
    }

    // ------------------------------------------------------------------ shared

    /**
     * Pull the token (header preferred, cookie fallback), verify it for the
     * given audience, return the payload. Bails with 401 on any failure.
     *
     * @return array<string,mixed>
     */
    private static function verifiedPayload(string $audience, string $cookieName): array
    {
        $token = self::extractBearer() ?? Cookies::readCookie($cookieName);
        if ($token === null || $token === '') {
            ciq_error('unauthorized', 'missing or malformed credentials', 401);
        }

        try {
            $payload = Jwt::verify($token, $audience);
        } catch (\Throwable $e) {
            ciq_error('unauthorized', 'invalid token: ' . $e->getMessage(), 401);
        }

        $sub = $payload['sub'] ?? null;
        if (!is_string($sub) || $sub === '') {
            ciq_error('unauthorized', 'token missing subject', 401);
        }
        return $payload;
    }

    /**
     * @param  array<string,mixed> $payload
     * @return array<string,mixed>
     */
    private static function tokenMeta(array $payload): array
    {
        return [
            'aud' => $payload['aud'],
            'iat' => $payload['iat'],
            'exp' => $payload['exp'],
            'jti' => $payload['jti'] ?? null,
        ];
    }

    /**
     * Pulls the bearer token out of the request. Tries every header name
     * PHP might surface depending on SAPI (built-in server, FPM, mod_php,
     * Apache rewrite). Returns null if no usable token is present.
     */
    private static function extractBearer(): ?string
    {
        $candidates = [
            $_SERVER['HTTP_AUTHORIZATION']          ?? null,
            $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? null,
        ];

        if (function_exists('getallheaders')) {
            foreach (getallheaders() as $k => $v) {
                if (strcasecmp($k, 'Authorization') === 0) {
                    $candidates[] = $v;
                }
            }
        }

        foreach ($candidates as $header) {
            if (!is_string($header) || $header === '') {
                continue;
            }
            if (preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $header, $m)) {
                return $m[1];
            }
        }
        return null;
    }
}
