<?php
declare(strict_types=1);

namespace CIQ;

/**
 * Tiny HS256 JWT (no Composer dependency).
 *
 * Two audiences per ARCHITECTURE.md: 'client' (user JWTs) and 'admin' (admin
 * JWTs). verify() refuses tokens whose `aud` does not match what the route
 * expects, so a leaked client token cannot call admin endpoints.
 *
 * Secret resolution order:
 *   1. env CIQ_JWT_SECRET                       (production)
 *   2. file storage/.jwt_secret                 (cached dev secret)
 *   3. autogenerate 32 random bytes → write (2)  (first dev run)
 */
final class Jwt
{
    public const AUD_CLIENT = 'client';
    public const AUD_ADMIN  = 'admin';

    private const ISS = 'chain-iq';
    private const ALG = 'HS256';

    private static ?string $secretCache = null;

    /**
     * @param array<string,mixed> $claims  Domain claims (sub, role, etc).
     * @param string              $audience One of AUD_CLIENT / AUD_ADMIN.
     * @param int                 $ttl      Seconds until expiry.
     */
    public static function sign(array $claims, string $audience, int $ttl): string
    {
        if ($audience !== self::AUD_CLIENT && $audience !== self::AUD_ADMIN) {
            throw new \InvalidArgumentException("Unknown JWT audience: $audience");
        }

        $now     = time();
        $payload = array_merge($claims, [
            'iss' => self::ISS,
            'aud' => $audience,
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + $ttl,
            'jti' => bin2hex(random_bytes(8)),
        ]);

        $header = ['alg' => self::ALG, 'typ' => 'JWT'];
        $h      = self::b64uEncode(json_encode($header,  JSON_UNESCAPED_SLASHES));
        $p      = self::b64uEncode(json_encode($payload, JSON_UNESCAPED_SLASHES));
        $sig    = hash_hmac('sha256', "$h.$p", self::secret(), true);

        return "$h.$p." . self::b64uEncode($sig);
    }

    /**
     * Returns the verified payload. Throws on any failure.
     *
     * @return array<string,mixed>
     */
    public static function verify(string $token, string $expectedAudience): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new \RuntimeException('malformed_token');
        }
        [$h, $p, $s] = $parts;

        $headerJson = self::b64uDecode($h);
        $header     = json_decode($headerJson, true);
        if (!is_array($header) || ($header['alg'] ?? '') !== self::ALG) {
            throw new \RuntimeException('bad_alg');
        }

        $expectedSig = hash_hmac('sha256', "$h.$p", self::secret(), true);
        $providedSig = self::b64uDecode($s);
        if (!hash_equals($expectedSig, $providedSig)) {
            throw new \RuntimeException('bad_signature');
        }

        $payload = json_decode(self::b64uDecode($p), true);
        if (!is_array($payload)) {
            throw new \RuntimeException('bad_payload');
        }

        $now = time();
        if (($payload['exp'] ?? 0) < $now)        throw new \RuntimeException('expired');
        if (($payload['nbf'] ?? 0) > $now)        throw new \RuntimeException('not_yet_valid');
        if (($payload['iss'] ?? null) !== self::ISS)         throw new \RuntimeException('bad_issuer');
        if (($payload['aud'] ?? null) !== $expectedAudience) throw new \RuntimeException('wrong_audience');

        return $payload;
    }

    // ----------------------------------------------------------------- secret

    private static function secret(): string
    {
        if (self::$secretCache !== null) {
            return self::$secretCache;
        }

        $env = getenv('CIQ_JWT_SECRET');
        if (is_string($env) && strlen($env) >= 32) {
            return self::$secretCache = $env;
        }

        $file = CIQ_STORAGE . '/.jwt_secret';
        if (is_file($file)) {
            $s = trim((string)file_get_contents($file));
            if (strlen($s) >= 32) {
                return self::$secretCache = $s;
            }
        }

        // First-run dev fallback: generate, persist (mode 0600), reuse forever.
        $s = bin2hex(random_bytes(32));
        if (!is_dir(CIQ_STORAGE)) {
            @mkdir(CIQ_STORAGE, 0775, true);
        }
        file_put_contents($file, $s);
        @chmod($file, 0600);
        return self::$secretCache = $s;
    }

    // -------------------------------------------------------- base64url codec

    private static function b64uEncode(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    private static function b64uDecode(string $s): string
    {
        $pad = strlen($s) % 4;
        if ($pad) {
            $s .= str_repeat('=', 4 - $pad);
        }
        $out = base64_decode(strtr($s, '-_', '+/'), true);
        if ($out === false) {
            throw new \RuntimeException('bad_base64');
        }
        return $out;
    }
}
