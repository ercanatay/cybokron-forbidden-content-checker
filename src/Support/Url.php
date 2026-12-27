<?php

declare(strict_types=1);

namespace ForbiddenChecker\Support;

/**
 * Splits HTTP(S) addresses. parse_url() must not be used for them: it asks the C library which bytes
 * are control characters, and on macOS some bytes of UTF-8 letters are ("ş" is C5 9F).
 */
final class Url
{
    /**
     * @return array{scheme: string, host: string, port: int|null, path: string, query: string}|null
     *         The host as written, without user and password. The path and "?query" are as written too.
     */
    public static function split(string $url): ?array
    {
        if (preg_match('~^(https?)://([^/?#]*)([^?#]*)(\?[^#]*)?~i', $url, $parts) !== 1) {
            return null;
        }

        $scheme = strtolower($parts[1]);
        $host = substr($parts[2], (int) strrpos('@' . $parts[2], '@')); // without user:password@
        $port = null;
        if (preg_match('/^(.*):(\d{0,5})$/sD', $host, $match) === 1) {
            $host = $match[1];
            $port = $match[2] === '' ? null : (int) $match[2];
        }
        if ($host === '' || ($port !== null && ($port < 1 || $port > 65535))) {
            return null;
        }

        return [
            'scheme' => $scheme,
            'host' => $host,
            'port' => $port === self::defaultPort($scheme) ? null : $port,
            'path' => $parts[3],
            'query' => $parts[4] ?? '',
        ];
    }

    public static function host(string $url): string
    {
        return self::split($url)['host'] ?? '';
    }

    public static function defaultPort(string $scheme): int
    {
        return $scheme === 'https' ? 443 : 80;
    }
}
