<?php

declare(strict_types=1);

namespace ForbiddenChecker\Support;

final class EnvLoader
{
    /**
     * Loads KEY=VALUE pairs from an .env file. Variables that already exist in the
     * process environment (container, hosting panel, process manager) are kept.
     *
     * Values are taken literally: one pair of surrounding quotes is stripped, but
     * there is no interpolation, escaping or inline comment support.
     */
    public static function load(string $file): void
    {
        if (!is_file($file) || !is_readable($file)) {
            return;
        }

        foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                continue;
            }

            [$key, $value] = explode('=', $line, 2);
            $key = trim($key);
            if ($key === '' || getenv($key) !== false) {
                continue;
            }

            putenv($key . '=' . self::stripQuotes(trim($value)));
        }
    }

    private static function stripQuotes(string $value): string
    {
        if (strlen($value) >= 2 && ($value[0] === '"' || $value[0] === "'") && $value[-1] === $value[0]) {
            return substr($value, 1, -1);
        }

        return $value;
    }
}
