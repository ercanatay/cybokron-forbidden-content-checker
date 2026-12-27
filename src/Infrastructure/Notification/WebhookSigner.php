<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Notification;

/**
 * Signs webhooks as described by https://www.standardwebhooks.com, so that receivers can use an
 * existing library: HMAC-SHA256 over "<id>.<timestamp>.<body>".
 */
final class WebhookSigner
{
    private const PREFIX = 'whsec_';
    private const MIN_LENGTH = 16;

    /** Secret of an installation that has not set one. Everything is signed, there is no unsigned mode. */
    public static function derivedSecret(string $appSecret): string
    {
        return self::PREFIX . base64_encode(hash_hkdf('sha256', $appSecret, 32, 'fcc:webhook'));
    }

    public static function isUsableSecret(string $secret): bool
    {
        return strlen(self::key($secret)) >= self::MIN_LENGTH;
    }

    /**
     * @return array<int, string> Header lines
     */
    public static function headers(string $secret, string $id, int $timestamp, string $body): array
    {
        return [
            'webhook-id: ' . $id,
            'webhook-timestamp: ' . $timestamp,
            'webhook-signature: v1,' . base64_encode(hash_hmac('sha256', $id . '.' . $timestamp . '.' . $body, self::key($secret), true)),
        ];
    }

    /** "whsec_" announces Base64; any other secret is used as it is. */
    private static function key(string $secret): string
    {
        return str_starts_with($secret, self::PREFIX)
            ? (string) base64_decode(substr($secret, strlen(self::PREFIX)), true)
            : $secret;
    }
}
