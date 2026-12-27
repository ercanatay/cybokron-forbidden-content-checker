<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

final class LimitExceededException extends \RuntimeException
{
    public function __construct(public readonly string $field, public readonly int $limit)
    {
        parent::__construct('Limit exceeded: ' . $field . ' (at most ' . $limit . ').');
    }
}
