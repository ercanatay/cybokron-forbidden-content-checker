<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

use ForbiddenChecker\Support\HostName;
use PDO;

/**
 * Allowlist and denylist. The HTTP client asks for every request and redirect, so there is no
 * path around it.
 *
 * - A denied host is denied with all its subdomains.
 * - An allowed host is allowed with its "www." form only. If there is an allowlist, nothing else is.
 */
final class DomainPolicy
{
    /** @var array{allow: array<int, string>, deny: array<int, string>, restricted: bool}|null */
    private ?array $lists = null;

    public function __construct(private readonly PDO $pdo)
    {
    }

    /** Host of an entry as typed by an administrator ("example.com", "https://example.com/") or as stored. */
    public static function hostOf(string $entry): ?string
    {
        if (filter_var(trim($entry), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return self::canonical(trim($entry));
        }

        return preg_match('~^(?:https?://)?(\[[^\]]+\]|[^/?#@:\[\]]+)(?::\d+)?/?$~iD', trim($entry), $match) === 1
            ? HostName::canonical($match[1])
            : null;
    }

    public function isAllowed(string $host): bool
    {
        if ($host === '') {
            return false;
        }

        $lists = $this->lists();
        if (!$lists['restricted'] && $lists['deny'] === []) {
            return true;
        }

        $host = self::canonical($host);
        if ($host === null) {
            return false;
        }

        foreach ($lists['deny'] as $denied) {
            if ($host === $denied || str_ends_with($host, '.' . $denied)) {
                return false;
            }
        }

        return !$lists['restricted'] || array_intersect([$host, 'www.' . $host, self::withoutWww($host)], $lists['allow']) !== [];
    }

    /**
     * @param bool $subdomains Whether subdomains of the site belong to it
     */
    public static function isSameSite(string $host, string $site, bool $subdomains = false): bool
    {
        $host = self::canonical($host);
        $site = self::canonical($site);
        if ($host === null || $site === null) {
            return false;
        }
        $site = self::withoutWww($site);

        return self::withoutWww($host) === $site || ($subdomains && str_ends_with($host, '.' . $site));
    }

    /** Worker processes are long-lived; called before every job. */
    public function clearCache(): void
    {
        $this->lists = null;
    }

    /**
     * @return array{allow: array<int, string>, deny: array<int, string>, restricted: bool}
     */
    private function lists(): array
    {
        if ($this->lists === null) {
            $lists = ['allow' => [], 'deny' => [], 'restricted' => false];
            foreach ($this->pdo->query('SELECT list_type, domain FROM domain_policies')->fetchAll() as $row) {
                $type = $row['list_type'] === 'allow' ? 'allow' : 'deny';
                // An unusable allow entry of an earlier version still means "nothing but the list".
                $lists['restricted'] = $lists['restricted'] || $type === 'allow';
                $host = self::hostOf((string) $row['domain']);
                if ($host !== null) {
                    $lists[$type][] = $host;
                }
            }
            $this->lists = $lists;
        }

        return $this->lists;
    }

    /** Also for hosts that are canonical already, where IPv6 addresses have no brackets. */
    private static function canonical(string $host): ?string
    {
        return HostName::canonical(filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? '[' . $host . ']' : $host);
    }

    private static function withoutWww(string $host): string
    {
        return str_starts_with($host, 'www.') ? substr($host, 4) : $host;
    }
}
