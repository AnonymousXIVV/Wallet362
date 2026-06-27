<?php
declare(strict_types=1);

namespace CIQ\Lib;

/**
 * Outbound mail stub.
 *
 * No SMTP is configured for this project. Every send is appended to
 * `storage/mail.log` as a JSONL line. In dev, callers may also include the
 * raw URL/token in the JSON response (gated by CIQ_DEV_RETURN_TOKENS=1, the
 * default in dev) so the React UI can walk the user through the flow without
 * a real inbox.
 *
 * In production, swap deliver() for a real provider (Postmark, SES, SendGrid,
 * Resend) — the route handlers don't change.
 */
final class Mailer
{
    public static function deliver(string $to, string $subject, string $body, array $context = []): void
    {
        $line = json_encode([
            'ts'      => gmdate('Y-m-d\TH:i:s\Z'),
            'to'      => $to,
            'subject' => $subject,
            'body'    => $body,
            'context' => $context,
        ], JSON_UNESCAPED_SLASHES) . "\n";

        $dir = CIQ_STORAGE;
        if (!is_dir($dir)) @mkdir($dir, 0775, true);
        @file_put_contents($dir . '/mail.log', $line, FILE_APPEND);
    }

    /** True when dev mode should leak generated URLs/tokens in the API response. */
    public static function devReturnTokens(): bool
    {
        $env = getenv('CIQ_DEV_RETURN_TOKENS');
        if ($env === false || $env === '') return true;       // default ON in dev
        return $env === '1' || strtolower($env) === 'true';
    }

    /**
     * Build a frontend URL for a one-shot token. The `appOrigin` falls back
     * to the request's own Host header so the link works in dev + preview
     * without env config.
     */
    public static function frontendUrl(string $path, array $query = []): string
    {
        $origin = getenv('CIQ_APP_ORIGIN');
        if (!is_string($origin) || $origin === '') {
            $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
            $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
            $origin = "$scheme://$host";
        }
        $qs = $query !== [] ? ('?' . http_build_query($query)) : '';
        return rtrim($origin, '/') . $path . $qs;
    }
}
