<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

/**
 * How much one request may ask for. A check is one keyword on one target; each takes several
 * requests to the target.
 */
final class ScanLimits
{
    private const TARGET_LENGTH = 2048;
    private const KEYWORD_LENGTH = 500;

    public function __construct(
        private readonly int $targets = 1000,
        private readonly int $keywords = 100,
        private readonly int $checks = 10000,
        private readonly int $syncChecks = 50,
        public readonly int $queuedPerUser = 100
    ) {
    }

    /**
     * @param array<int, mixed> $targets
     * @param array<int, mixed> $keywords
     * @param array<int, mixed> $excludeKeywords
     * @param bool $interactive The scan runs while a web request waits for it
     * @throws LimitExceededException
     */
    public function check(array $targets, array $keywords, array $excludeKeywords = [], bool $interactive = false): void
    {
        $this->atMost('targets', count($targets), $this->targets);
        $this->atMost('keywords', count($keywords), $this->keywords);
        $this->atMost('excludeKeywords', count($excludeKeywords), $this->keywords);
        $this->atMost('targetLength', $this->longest($targets), self::TARGET_LENGTH);
        $this->atMost('keywordLength', $this->longest([...$keywords, ...$excludeKeywords]), self::KEYWORD_LENGTH);
        $this->atMost($interactive ? 'syncChecks' : 'checks', count($targets) * count($keywords), $interactive ? $this->syncChecks : $this->checks);
    }

    private function atMost(string $field, int $value, int $limit): void
    {
        if ($value > $limit) {
            throw new LimitExceededException($field, $limit);
        }
    }

    /** @param array<int, mixed> $values */
    private function longest(array $values): int
    {
        return max([0, ...array_map(static fn (mixed $value): int => is_scalar($value) ? strlen((string) $value) : 0, array_values($values))]);
    }
}
