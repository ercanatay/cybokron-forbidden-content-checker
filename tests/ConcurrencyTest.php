<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Security\RateLimiter;

/**
 * Parallel processes on one SQLite file must neither fail with "database is locked" nor lose updates.
 */
final class ConcurrencyTest extends TestCase
{
    private const WORKERS = 4;
    private const ROUNDS = 100;

    public function run(): void
    {
        $dbPath = $this->tmpDir() . '/concurrency.sqlite';
        $pdo = (new Database($dbPath))->pdo();
        (new Migrator($pdo, dirname(__DIR__) . '/database/schema.sql'))->migrate();

        $limiter = new RateLimiter($pdo, 600);
        $this->assertSame([true, true, false], [$limiter->check('x', 2), $limiter->check('x', 2), $limiter->check('x', 2)]);

        for ($i = 0; $i < self::WORKERS * self::ROUNDS; $i++) {
            $pdo->exec("INSERT INTO scan_jobs (created_by, status, keywords_json, exclude_keywords_json, options_json, created_at, updated_at)
                VALUES (1, 'queued', '[]', '[]', '{}', datetime('now'), datetime('now'))");
        }

        $script = $this->tmpDir() . '/concurrency.php';
        file_put_contents($script, '<?php
            require ' . var_export(dirname(__DIR__) . '/src/bootstrap.php', true) . ';
            $pdo = (new ForbiddenChecker\Infrastructure\Db\Database($argv[1]))->pdo();
            $queue = new ForbiddenChecker\Infrastructure\Queue\QueueService($pdo, 120);
            $limiter = new ForbiddenChecker\Infrastructure\Security\RateLimiter($pdo, 600);
            for ($i = 0; $i < ' . self::ROUNDS . '; $i++) {
                $limiter->check("shared", 1);
                $queue->claimNext($argv[2]) ?? exit(2);
            }
        ');

        $processes = [];
        for ($i = 0; $i < self::WORKERS; $i++) {
            $processes[] = proc_open(
                [PHP_BINARY, '-d', 'display_errors=stderr', $script, $dbPath, 'w' . $i],
                [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', $script . '.err', 'a']],
                $pipes
            );
        }
        foreach ($processes as $process) {
            $exitCode = proc_close($process);
            $this->assertSame(0, $exitCode, 'Concurrent worker failed: ' . file_get_contents($script . '.err'));
        }

        $this->assertSame(self::WORKERS * self::ROUNDS, (int) $pdo->query("SELECT hits FROM rate_limits WHERE bucket = 'shared'")->fetchColumn());
        $this->assertSame(0, (int) $pdo->query("SELECT COUNT(*) FROM scan_jobs WHERE status = 'queued'")->fetchColumn());
    }
}
