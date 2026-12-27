<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

abstract class TestCase
{
    protected int $assertions = 0;
    private static ?string $tmpDir = null;

    /**
     * Shared temporary directory, removed when the process ends. Tests must not write
     * to storage/, which belongs to the real installation.
     */
    protected function tmpDir(): string
    {
        if (self::$tmpDir === null) {
            $dir = sys_get_temp_dir() . '/fcc-tests-' . bin2hex(random_bytes(6));
            mkdir($dir, 0775, true);
            register_shutdown_function(static function () use ($dir): void {
                $iterator = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
                    \RecursiveIteratorIterator::CHILD_FIRST
                );
                foreach ($iterator as $item) {
                    $item->isDir() && !$item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
                }
                @rmdir($dir);
            });
            self::$tmpDir = $dir;
        }

        return self::$tmpDir;
    }

    protected function assertTrue(bool $condition, string $message = 'Expected condition to be true'): void
    {
        $this->assertions++;
        if (!$condition) {
            throw new \RuntimeException($message);
        }
    }

    protected function assertSame(mixed $expected, mixed $actual, string $message = ''): void
    {
        $this->assertions++;
        if ($expected !== $actual) {
            $msg = $message !== '' ? $message : sprintf('Expected %s but got %s', var_export($expected, true), var_export($actual, true));
            throw new \RuntimeException($msg);
        }
    }

    protected function assertNotNull(mixed $actual, string $message = 'Expected value not to be null'): void
    {
        $this->assertions++;
        if ($actual === null) {
            throw new \RuntimeException($message);
        }
    }

    public function assertionCount(): int
    {
        return $this->assertions;
    }
}
