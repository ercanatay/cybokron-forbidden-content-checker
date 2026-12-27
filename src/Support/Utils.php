<?php

declare(strict_types=1);

namespace ForbiddenChecker\Support;

final class Utils
{
    public static function traceId(): string
    {
        return bin2hex(random_bytes(16));
    }

    /**
     * @param array<int, string> $roles
     */
    public static function hasAnyRole(array $roles, array $required): bool
    {
        foreach ($required as $role) {
            if (in_array($role, $roles, true)) {
                return true;
            }
        }

        return false;
    }

    /** Text of a request value; arrays and objects count as missing. */
    public static function text(mixed $value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    public static function nowIso(): string
    {
        return gmdate('Y-m-d\TH:i:s\Z');
    }

    public static function randomBase32Secret(int $length = 20): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $secret = '';
        for ($i = 0; $i < $length; $i++) {
            $secret .= $alphabet[random_int(0, strlen($alphabet) - 1)];
        }

        return $secret;
    }

    /**
     * Case folding for keyword matching. Lower-casing turns "İ" into "i" plus a combining
     * dot, and Turkish text mixes "I"/"ı"/"i"; all of them compare as "i".
     */
    public static function foldCase(string $input): string
    {
        return str_replace(["i\u{0307}", 'ı'], 'i', mb_strtolower($input, 'UTF-8'));
    }

    /**
     * Wraps a user supplied pattern; a control character as delimiter needs no escaping.
     */
    public static function regex(string $pattern): string
    {
        return "\x01" . $pattern . "\x01iu";
    }

    public static function isValidRegex(string $pattern): bool
    {
        return @preg_match(self::regex($pattern), '') !== false;
    }

    public static function normalizeWhitespace(string $input): string
    {
        return trim((string) preg_replace('/\s+/u', ' ', $input));
    }
}
