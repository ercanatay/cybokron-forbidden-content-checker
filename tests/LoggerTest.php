<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Logging\Logger;

final class LoggerTest extends TestCase
{
    public function run(): void
    {
        $file = $this->tmpDir() . '/logger.log';
        $logger = new Logger($file);
        $logger->error("Invalid regular expression: a\r\n[2026-01-01T00:00:00Z] INFO forged\x1B[2J şey", ['input' => "b\nc", 'bytes' => "\xFF"]);

        $lines = file($file, FILE_IGNORE_NEW_LINES) ?: [];
        $this->assertSame(1, count($lines), 'Input must not be able to add log entries.');
        $this->assertTrue(str_contains($lines[0], 'a\x0D\x0A[2026') && str_contains($lines[0], '\x1B[2J şey'), $lines[0]);
        $this->assertTrue(str_contains($lines[0], '"input":"b\nc"') && str_contains($lines[0], '"bytes"'), 'Context with invalid UTF-8 must not get lost.');
    }
}
