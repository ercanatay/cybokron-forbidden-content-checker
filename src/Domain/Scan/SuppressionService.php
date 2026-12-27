<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Support\HostName;
use ForbiddenChecker\Support\Utils;
use PDO;

final class SuppressionService
{
    /** @var array<int, array<string, mixed>>|null In-memory cache of active suppression rules to avoid repeated DB queries during a single scan */
    private ?array $cachedRules = null;

    public function __construct(private readonly PDO $pdo, private readonly ?Logger $logger = null)
    {
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function activeRules(): array
    {
        // Return cached rules if available. Cache lifetime is controlled by
        // callers (ScanService clears it per job) to avoid stale data in long-lived workers.
        if ($this->cachedRules !== null) {
            return $this->cachedRules;
        }

        $stmt = $this->pdo->query(
            "SELECT id, name, pattern, scope_domain, created_by
             FROM suppression_rules
             WHERE is_active = 1"
        );

        $this->cachedRules = $stmt->fetchAll() ?: [];

        return $this->cachedRules;
    }

    /**
     * Clear the in-memory rules cache, forcing a fresh DB query on the next call.
     * Useful after suppression rules have been modified.
     */
    public function clearCache(): void
    {
        $this->cachedRules = null;
    }

    /**
     * Whether a pattern would hide practically everything, like "." or "https". Such a rule makes
     * every site look clean.
     */
    public static function isTooBroad(string $pattern): bool
    {
        // The texts of a group have nothing in common but what every text of its kind has.
        foreach ([[''], ['abc', '789', 'Ş !'], ['https://example.com/a', 'https://kwq.gov/7'], ['http://example.com/a', 'http://kwq.gov/7']] as $texts) {
            if (count(array_filter($texts, static fn (string $text): bool => @preg_match(Utils::regex($pattern), $text) === 1)) === count($texts)) {
                return true;
            }
        }

        return false;
    }

    public function isSuppressed(string $title, string $url, string $domain): bool
    {
        $rules = $this->activeRules();
        foreach ($rules as $rule) {
            $scope = (string) ($rule['scope_domain'] ?? '');
            if ($scope !== '' && (DomainPolicy::hostOf($scope) ?? $scope) !== (HostName::canonical($domain) ?? $domain)) {
                continue;
            }

            $pattern = (string) ($rule['pattern'] ?? '');
            if ($pattern === '') {
                continue;
            }

            $regex = Utils::regex($pattern);
            foreach ([$title, $url] as $text) {
                $result = @preg_match($regex, $text);
                if ($result === 1) {
                    return true;
                }
                if ($result === false) {
                    // Rather show a match too many than hide one.
                    $this->logger?->warning('A suppression rule could not be checked.', ['rule' => (int) $rule['id'], 'error' => preg_last_error_msg()]);
                }
            }
        }

        return false;
    }
}
