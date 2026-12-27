<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Auth;

/**
 * What an API token may do. A token never exceeds the role of its owner; the scope narrows it.
 */
final class TokenScope
{
    public const SCAN_READ = 'scan:read';
    public const SCAN_WRITE = 'scan:write';
    public const REPORT_READ = 'report:read';
    public const METRICS_READ = 'metrics:read';
    public const ADMIN_WRITE = 'admin:write';

    public const DEFAULT = 'scan:read scan:write report:read';

    /** Not grantable: any valid token will do. */
    public const ANY = 'any';
    /** Not grantable: tokens are refused, the endpoint needs an interactive login. */
    public const NONE = 'none';

    private const GRANTABLE = [self::SCAN_READ, self::SCAN_WRITE, self::REPORT_READ, self::METRICS_READ, self::ADMIN_WRITE];

    /**
     * @return array<int, string> Known scopes of a stored list; anything else grants nothing
     */
    public static function known(string $list): array
    {
        return array_values(array_intersect(self::GRANTABLE, self::split($list)));
    }

    public static function isValid(string $list): bool
    {
        $scopes = self::split($list);

        return $scopes !== [] && array_diff($scopes, self::GRANTABLE) === [];
    }

    /**
     * @param array<string, mixed> $user Result of AuthService::currentUser()
     */
    public static function permits(array $user, string $required): bool
    {
        if ($user['auth_type'] !== 'token') {
            return true;
        }

        return $required === self::ANY || ($required !== self::NONE && in_array($required, $user['scopes'] ?? [], true));
    }

    /** @return array<int, string> */
    private static function split(string $list): array
    {
        return preg_split('/\s+/', $list, -1, PREG_SPLIT_NO_EMPTY) ?: [];
    }
}
