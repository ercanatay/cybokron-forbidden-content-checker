<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Scan\CronExpression;

final class CronExpressionTest extends TestCase
{
    public function run(): void
    {
        // Sunday 2026-12-27 13:24:10 UTC
        $cases = [
            '* * * * *' => '2026-12-27 13:25',
            '*/15 * * * *' => '2026-12-27 13:30',
            '24 13 * * *' => '2026-12-28 13:24',
            '0 3 * * *' => '2026-12-28 03:00',
            '0 9-17/4 * * 1-5' => '2026-12-28 09:00',
            '0 0 1 * *' => '2027-01-01 00:00',
            '30 6 * * 7' => '2027-01-03 06:30',
            '0 0 13 * 5' => '2027-01-01 00:00',
            '0 0 29 2 *' => '2028-02-29 00:00',
            '5,50 13 * * 0' => '2026-12-27 13:50',
        ];
        foreach ($cases as $expression => $expected) {
            $next = CronExpression::parse($expression)?->nextRun((int) strtotime('2026-12-27 13:24:10 UTC'));
            $this->assertSame($expected, gmdate('Y-m-d H:i', (int) $next), 'Unexpected next run for ' . $expression . ': ' . gmdate('Y-m-d H:i', (int) $next));
        }

        foreach (['', 'a b c d e', '60 * * * *', '* * * *', '*/0 * * * *', '5-1 * * * *', '* * 0 * *', '1,, * * * *'] as $invalid) {
            $this->assertSame(null, CronExpression::parse($invalid), 'Should be rejected: ' . $invalid);
        }

        $this->assertSame(null, CronExpression::parse('0 0 30 2 *')?->nextRun(time()), 'February 30 never occurs.');
    }
}
