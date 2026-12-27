<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Auth;

final class LoginThrottledException extends \RuntimeException
{
    public function __construct(public readonly int $retryAfter)
    {
        parent::__construct('Too many login attempts.');
    }
}
