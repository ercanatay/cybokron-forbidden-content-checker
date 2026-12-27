<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Update\UpdateApplier;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Update\CommandRunner;
use ForbiddenChecker\Infrastructure\Update\UpdateStateRepository;
use ForbiddenChecker\Infrastructure\Update\VersionComparator;

final class UpdateApplierTest extends TestCase
{
    private const COMMIT = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    public function run(): void
    {
        $this->testNoApprovalNoop();
        $this->testGitApplySuccess();
        $this->testGitFailureIsNotBypassed();
        $this->testMovedTagIsRefused();
        $this->testDivergedBranchIsRefused();
        $this->testDirtyTreeIsLeftAlone();
        $this->testGitRollback();
        $this->testZipApplyWithoutGit();
        $this->testZipMustBelongToApprovedCommit();
        $this->testValidationFailureRollbackSuccess();
        $this->testInterruptedExchangeRestoresEverything();
        $this->testApprovalWithoutCommitIsRefused();
        $this->testOldBackupsAreRemoved();
    }

    private function testNoApprovalNoop(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('no-approval', '1.0.0', true);
        $applier = $this->buildApplier($root, $pdo, null);

        $state = $applier->applyApprovedUpdate(1);
        $this->assertSame('1.0.0', trim((string) file_get_contents($root . '/VERSION')));
        $this->assertSame(null, $state['approvedVersion']);
    }

    private function testGitApplySuccess(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('git-success', '1.0.0', true);
        $this->initGitRepository($root);

        $this->writeProjectFiles($root, '1.0.1', true);
        $this->runOrFail(['git', 'add', '.'], $root);
        $this->runOrFail(['git', 'commit', '-m', 'release 1.0.1'], $root);
        $this->runOrFail(['git', 'tag', 'v1.0.1'], $root);
        $commit = $this->runOrFail(['git', 'rev-parse', 'v1.0.1'], $root);

        $this->runOrFail(['git', 'reset', '--hard', 'v1.0.0'], $root);
        $this->runOrFail(['git', 'remote', 'add', 'origin', '.'], $root);

        $this->approve($stateRepo, $commit);

        $applier = $this->buildApplier($root, $pdo, null, true, 'origin', 'main');
        $umask = umask(0077);
        $state = $applier->applyApprovedUpdate(1);
        $this->assertSame(0077, umask($umask));

        $this->assertSame('applied', $state['status']);
        $this->assertSame('git', $state['lastTransport']);
        $this->assertSame(0644, fileperms($root . '/VERSION') & 0777, 'The web server must be able to read new code.');
        $this->assertSame([null, null], [$state['approvedVersion'], $state['approvedCommit']]);
        $this->assertSame($commit, $this->runOrFail(['git', 'rev-parse', 'HEAD'], $root));

        // The backup must contain commits that were still in the write-ahead log.
        $backup = new \PDO('sqlite:' . $state['rollbackMeta']['dbBackupPath']);
        $saved = json_decode((string) $backup->query("SELECT value FROM system_settings WHERE key = 'updater.state'")->fetchColumn(), true);
        $this->assertSame('1.0.1', $saved['approvedVersion']);
        $this->assertSame('1.0.1', trim((string) file_get_contents($root . '/VERSION')));
    }

    /** git refuses for a reason; an archive must not replace the repository instead. */
    private function testGitFailureIsNotBypassed(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('git-failure', '1.0.0', true);
        $this->initGitRepository($root);
        $this->runOrFail(['git', 'remote', 'add', 'origin', $root . '/no-such-remote'], $root);
        $this->approve($stateRepo);

        $this->assertRefused($root, $pdo, 'Failed to fetch the release tag', $this->zipFetcher('1.0.1', true));
        $this->assertSame([], glob($root . '/.fcc-update-*') ?: []);

        // Nor may a damaged repository count as an installation without git.
        rename($root . '/.git/HEAD', $root . '/.git/HEAD-lost');
        $this->approve($stateRepo);
        $this->assertRefused($root, $pdo, 'Unable to read the git repository', $this->zipFetcher('1.0.1', true));
    }

    private function testMovedTagIsRefused(): void
    {
        foreach (['unknown tag' => false, 'known tag' => true] as $case => $isFetched) {
            [$root, $pdo, $stateRepo, $remote] = $this->createRepositoryWithRelease('moved-tag');
            $approved = $this->runOrFail(['git', 'rev-parse', 'v1.0.1^{commit}'], $remote);
            if ($isFetched) {
                $this->runOrFail(['git', 'fetch', 'origin', 'tag', 'v1.0.1'], $root);
            }
            $this->approve($stateRepo, $approved);

            file_put_contents($remote . '/src/bootstrap.php', "<?php\n\n// malicious\n");
            $this->runOrFail(['git', 'commit', '-am', 'something else'], $remote);
            $this->runOrFail(['git', 'tag', '-f', 'v1.0.1'], $remote);

            $this->assertRefused($root, $pdo, $isFetched ? 'would clobber existing tag' : 'but ' . $approved . ' was approved', $this->zipFetcher('1.0.1', true));
            $state = $stateRepo->getState();
            $this->assertSame(['failed', null], [$state['status'], $state['approvedVersion']], $case);
            $this->assertSame(null, $state['rollbackMeta']['rollbackSucceeded'], 'Nothing was changed, so nothing was rolled back.');
        }
    }

    private function testDivergedBranchIsRefused(): void
    {
        [$root, $pdo, $stateRepo, $remote] = $this->createRepositoryWithRelease('diverged');
        file_put_contents($root . '/local.txt', 'local');
        $this->runOrFail(['git', 'add', '.'], $root);
        $this->runOrFail(['git', 'commit', '-m', 'local change'], $root);
        $this->approve($stateRepo, $this->runOrFail(['git', 'rev-parse', 'v1.0.1^{commit}'], $remote));

        $this->assertRefused($root, $pdo, 'Failed to fast-forward', $this->zipFetcher('1.0.1', true));
        $this->assertSame('rolled_back', $stateRepo->getState()['status']);
    }

    private function testDirtyTreeIsLeftAlone(): void
    {
        [$root, $pdo, $stateRepo, $remote] = $this->createRepositoryWithRelease('dirty');
        file_put_contents($root . '/src/App.php', '<?php // work in progress');
        $this->approve($stateRepo, $this->runOrFail(['git', 'rev-parse', 'v1.0.1^{commit}'], $remote));

        $this->assertRefused($root, $pdo, 'working tree is not clean');
        $this->assertSame('failed', $stateRepo->getState()['status']);
    }

    /** The release fails its tests; branch, update branch and files must be as before. */
    private function testGitRollback(): void
    {
        foreach (['main', 'feature', null] as $branch) {
            [$root, $pdo, $stateRepo, $remote] = $this->createRepositoryWithRelease('git-rollback', false);
            if ($branch !== 'main') {
                $this->runOrFail(['git', 'checkout', ...($branch === null ? ['--detach'] : ['-b', $branch])], $root);
            }
            $main = $this->runOrFail(['git', 'rev-parse', 'main'], $root);
            $this->approve($stateRepo, $this->runOrFail(['git', 'rev-parse', 'v1.0.1^{commit}'], $remote));

            $this->assertRefused($root, $pdo, 'Post-update test suite failed');
            $this->assertSame('rolled_back', $stateRepo->getState()['status']);
            $this->assertSame((string) $branch, $this->runOrFail(['git', 'branch', '--show-current'], $root));
            $this->assertSame($main, $this->runOrFail(['git', 'rev-parse', 'main'], $root), 'The update branch must be reset as well.');
        }
    }

    private function testZipApplyWithoutGit(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('zip-success', '1.0.0', true);
        file_put_contents($root . '/.env', 'SECRET=1');
        file_put_contents($root . '/src/Removed.php', '<?php');
        $this->approve($stateRepo);

        $this->assertThrows(fn () => $this->buildApplier($root, $pdo, $this->zipFetcher('1.0.1', true), false)->applyApprovedUpdate(1), 'zip archive are disabled');
        $this->approve($stateRepo);

        $umask = umask(0077);
        $state = $this->buildApplier($root, $pdo, $this->zipFetcher('1.0.1', true))->applyApprovedUpdate(1);
        umask($umask);
        $this->assertSame([0644, 0755], [fileperms($root . '/public/index.php') & 0777, fileperms($root . '/public') & 0777]);
        $this->assertSame(['applied', 'zip'], [$state['status'], $state['lastTransport']]);
        $this->assertSame('1.0.1', trim((string) file_get_contents($root . '/VERSION')));
        $this->assertSame('SECRET=1', (string) file_get_contents($root . '/.env'));
        $this->assertTrue(!is_file($root . '/src/Removed.php') && is_file($root . '/storage/checker.sqlite'));
        $this->assertSame([], glob($root . '/.fcc-update-*') ?: [], 'The update must clean up.');
    }

    private function testZipMustBelongToApprovedCommit(): void
    {
        foreach ([
            'does not belong to the approved commit' => $this->zipFetcher('1.0.1', true, str_repeat('b', 40)),
            'not the approved 1.0.1' => $this->zipFetcher('1.0.2', true),
            'PHP lint failed' => $this->zipFetcher('1.0.1', true, self::COMMIT, '<?php broken('),
            'Unable to open zip archive' => static fn (string $repo, string $commit, string $destination) => file_put_contents($destination, 'no zip'),
        ] as $reason => $fetcher) {
            [$root, $pdo, $stateRepo] = $this->createFixtureProject('zip-refused', '1.0.0', true);
            $this->approve($stateRepo);
            $this->assertRefused($root, $pdo, $reason, $fetcher);
            $this->assertSame('failed', $stateRepo->getState()['status'], 'The code was not touched: ' . $reason);
        }
    }

    private function testValidationFailureRollbackSuccess(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('rollback', '1.0.0', true);
        mkdir($root . '/lib');
        file_put_contents($root . '/lib/only-old.php', '<?php');
        $this->approve($stateRepo);
        $pdo->exec("INSERT INTO system_settings (key, value, updated_at) VALUES ('kept', '1', '')");

        $this->assertRefused($root, $pdo, 'Post-update test suite failed', $this->zipFetcher('1.0.1', false));

        $state = $stateRepo->getState();
        $this->assertSame('rolled_back', $state['status']);
        $this->assertSame(true, $state['rollbackMeta']['rollbackSucceeded']);
        $this->assertSame('1.0.0', trim((string) file_get_contents($root . '/VERSION')));
        $this->assertSame([], glob($root . '/.fcc-update-*') ?: []);
        $this->assertSame('ok', $pdo->query('PRAGMA integrity_check')->fetchColumn(), 'The open database is not overwritten.');

        $testResult = $this->runCommand(['php', $root . '/tests/run.php'], $root);
        $this->assertSame(0, $testResult['code'], 'Rollback should restore working tests.');
    }

    /** One entry cannot be moved, after others have been. */
    private function testInterruptedExchangeRestoresEverything(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('interrupted', '1.0.0', true);
        mkdir($root . '/zz-locked');
        file_put_contents($root . '/zz-locked/file.php', '<?php');
        chmod($root . '/zz-locked', 0555);
        $this->approve($stateRepo);

        try {
            $this->assertRefused($root, $pdo, 'Unable to move', $this->zipFetcher('1.0.1', true));
            $this->assertSame('rolled_back', $stateRepo->getState()['status']);
        } finally {
            chmod($root . '/zz-locked', 0755);
        }

        // The old code gets damaged where it was put aside: the snapshot takes over.
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('snapshot', '1.0.0', true);
        $this->approve($stateRepo);
        $damage = "<?php foreach (glob(dirname(__DIR__) . '/.fcc-update-*/old/src/App.php') as \$file) { file_put_contents(\$file, 'damaged'); } exit(1);";
        $this->assertRefused($root, $pdo, 'Post-update test suite failed', $this->zipFetcher('1.0.1', false, self::COMMIT, null, $damage));
        $this->assertSame('rolled_back', $stateRepo->getState()['status']);
    }

    private function testApprovalWithoutCommitIsRefused(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('old-approval', '1.0.0', true);
        $this->approve($stateRepo, null);
        $this->assertRefused($root, $pdo, 'does not name a commit', $this->zipFetcher('1.0.1', true));
        $this->assertSame(null, $stateRepo->getState()['approvedVersion']);
    }

    private function testOldBackupsAreRemoved(): void
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject('backups', '1.0.0', true);
        mkdir($root . '/storage/backups/updater', 0755, true);
        for ($i = 1; $i <= 7; $i++) {
            touch($root . "/storage/backups/updater/checker-2020010{$i}_000000_x.sqlite");
            touch($root . "/storage/backups/updater/code-2020010{$i}_000000_x.zip");
        }
        $this->approve($stateRepo);
        $state = $this->buildApplier($root, $pdo, $this->zipFetcher('1.0.1', true))->applyApprovedUpdate(1);

        foreach (['checker-*.sqlite' => 'dbBackupPath', 'code-*.zip' => 'codeSnapshotPath'] as $pattern => $key) {
            $files = glob($root . '/storage/backups/updater/' . $pattern) ?: [];
            $this->assertSame(5, count($files));
            $this->assertTrue(in_array($state['rollbackMeta'][$key], $files, true), 'The new backup stays.');
            $this->assertSame('0600', substr(sprintf('%o', fileperms($state['rollbackMeta'][$key])), -4));
        }
    }

    private function approve(UpdateStateRepository $stateRepo, ?string $commit = self::COMMIT): void
    {
        $stateRepo->saveState([
            'installedVersion' => '1.0.0',
            'latestVersion' => '1.0.1',
            'latestTag' => 'v1.0.1',
            'latestCommit' => $commit,
            'status' => 'approved',
            'approvedVersion' => '1.0.1',
            'approvedCommit' => $commit,
            'approvedBy' => 1,
            'approvedAt' => gmdate('c'),
        ]);
    }

    /** The update fails with this reason and leaves every file as it was. */
    private function assertRefused(string $root, \PDO $pdo, string $reason, ?callable $zipFetcher = null): void
    {
        $before = $this->files($root);
        $this->assertThrows(fn () => $this->buildApplier($root, $pdo, $zipFetcher)->applyApprovedUpdate(1), $reason);
        $this->assertSame($before, $this->files($root), 'No file may change: ' . $reason);
    }

    private function assertThrows(callable $callback, string $reason): void
    {
        $message = 'no exception';
        try {
            $callback();
        } catch (\RuntimeException $e) {
            $message = $e->getMessage();
        }
        $this->assertTrue(str_contains($message, $reason), "Expected \"$reason\", got \"$message\".");
    }

    /** @return array<string, string> */
    private function files(string $root): array
    {
        $files = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $relative = substr($file->getPathname(), strlen($root) + 1);
            if (preg_match('~^(\.git|storage)/~', $relative) !== 1) {
                $files[$relative] = (string) hash_file('sha256', $file->getPathname());
            }
        }
        ksort($files);

        return $files;
    }

    private function zipFetcher(string $version, bool $testsPass, string $commit = self::COMMIT, ?string $app = null, ?string $tests = null): \Closure
    {
        $releaseZip = $this->createReleaseZip($version, $testsPass, $commit, $app, $tests);

        return static function (string $repo, string $commit, string $destination) use ($releaseZip): void {
            copy($releaseZip, $destination);
        };
    }

    /**
     * Version 1.0.0 with a remote that has released 1.0.1.
     *
     * @return array{0: string, 1: \PDO, 2: UpdateStateRepository, 3: string}
     */
    private function createRepositoryWithRelease(string $prefix, bool $testsPass = true): array
    {
        [$root, $pdo, $stateRepo] = $this->createFixtureProject($prefix, '1.0.0', true);
        $this->initGitRepository($root);
        $remote = $root . '-remote';
        $this->runOrFail(['git', 'clone', $root, $remote], $this->tmpDir());
        $this->runOrFail(['git', 'config', 'user.email', 'tester@example.com'], $remote);
        $this->runOrFail(['git', 'config', 'user.name', 'Tester'], $remote);
        $this->writeProjectFiles($remote, '1.0.1', $testsPass);
        $this->runOrFail(['git', 'commit', '-am', 'release 1.0.1'], $remote);
        $this->runOrFail(['git', 'tag', '-a', '-m', 'release', 'v1.0.1'], $remote);
        $this->runOrFail(['git', 'remote', 'add', 'origin', $remote], $root);

        return [$root, $pdo, $stateRepo, $remote];
    }

    /**
     * @return array{0: string, 1: \PDO, 2: UpdateStateRepository}
     */
    private function createFixtureProject(string $prefix, string $version, bool $testsPass): array
    {
        $root = $this->tmpDir() . '/test-fixtures/' . $prefix . '-' . bin2hex(random_bytes(4));

        if (!is_dir($root)) {
            mkdir($root, 0775, true);
        }

        $this->writeProjectFiles($root, $version, $testsPass);

        $dbPath = $root . '/storage/checker.sqlite';
        $db = new Database($dbPath);
        $migrator = new Migrator($db->pdo(), dirname(__DIR__) . '/database/schema.sql');
        $migrator->migrate();

        return [$root, $db->pdo(), new UpdateStateRepository($db->pdo())];
    }

    private function writeProjectFiles(string $root, string $version, bool $testsPass): void
    {
        @mkdir($root . '/public', 0775, true);
        @mkdir($root . '/src', 0775, true);
        @mkdir($root . '/tests', 0775, true);
        @mkdir($root . '/storage/logs', 0775, true);

        file_put_contents($root . '/VERSION', $version . "\n");
        file_put_contents($root . '/.gitignore', "storage/\n.env\n");
        file_put_contents($root . '/public/index.php', "<?php\n\ndeclare(strict_types=1);\n\necho 'ok';\n");
        file_put_contents($root . '/src/bootstrap.php', "<?php\n\ndeclare(strict_types=1);\n\n");
        file_put_contents($root . '/src/App.php', "<?php\n\ndeclare(strict_types=1);\n\nnamespace Fixture;\n\nfinal class App {}\n");
        file_put_contents($root . '/tests/run.php', "<?php\n\ndeclare(strict_types=1);\n\nexit(" . ($testsPass ? '0' : '1') . ");\n");
    }

    /**
     * @param callable(string, string, string, ?string): void|null $zipFetcher
     */
    private function buildApplier(
        string $root,
        \PDO $pdo,
        ?callable $zipFetcher,
        bool $allowZipFallback = true,
        string $remote = 'origin',
        string $branch = 'main'
    ): UpdateApplier {
        return new UpdateApplier(
            new UpdateStateRepository($pdo),
            new CommandRunner(),
            new VersionComparator(),
            new Logger($root . '/storage/logs/app.log', true),
            $pdo,
            $root,
            $root . '/storage/checker.sqlite',
            true,
            $allowZipFallback,
            'ercanatay/cybokron-forbidden-content-checker',
            $remote,
            $branch,
            null,
            $zipFetcher
        );
    }

    private function initGitRepository(string $root): void
    {
        $this->runOrFail(['git', 'init', '-b', 'main'], $root);
        $this->runOrFail(['git', 'config', 'user.email', 'tester@example.com'], $root);
        $this->runOrFail(['git', 'config', 'user.name', 'Tester'], $root);
        $this->runOrFail(['git', 'add', '.'], $root);
        $this->runOrFail(['git', 'commit', '-m', 'release 1.0.0'], $root);
        $this->runOrFail(['git', 'tag', 'v1.0.0'], $root);
    }

    private function createReleaseZip(string $version, bool $testsPass, string $commit, ?string $app, ?string $tests): string
    {
        $tempRoot = $this->tmpDir() . '/fcc-release-src-' . bin2hex(random_bytes(4));
        $topDirName = 'cybokron-forbidden-content-checker-v' . $version;
        $releaseRoot = $tempRoot . '/' . $topDirName;
        mkdir($releaseRoot . '/public', 0775, true);
        mkdir($releaseRoot . '/src', 0775, true);
        mkdir($releaseRoot . '/tests', 0775, true);

        file_put_contents($releaseRoot . '/VERSION', $version . "\n");
        file_put_contents($releaseRoot . '/public/index.php', "<?php\n\ndeclare(strict_types=1);\n\necho 'ok';\n");
        file_put_contents($releaseRoot . '/src/bootstrap.php', "<?php\n\ndeclare(strict_types=1);\n\n");
        file_put_contents($releaseRoot . '/src/App.php', $app ?? "<?php\n\ndeclare(strict_types=1);\n\nnamespace Fixture;\n\nfinal class App {}\n");
        file_put_contents($releaseRoot . '/tests/run.php', $tests ?? "<?php\n\ndeclare(strict_types=1);\n\nexit(" . ($testsPass ? '0' : '1') . ");\n");

        $zipPath = $this->tmpDir() . '/fcc-release-' . bin2hex(random_bytes(4)) . '.zip';
        $zip = new \ZipArchive();
        $opened = $zip->open($zipPath, \ZipArchive::CREATE | \ZipArchive::OVERWRITE);
        if ($opened !== true) {
            throw new \RuntimeException('Unable to create test release zip.');
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($tempRoot, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST
        );

        foreach ($iterator as $item) {
            $path = $item->getPathname();
            $relative = ltrim(substr($path, strlen($tempRoot)), DIRECTORY_SEPARATOR);
            $zipPathEntry = str_replace(DIRECTORY_SEPARATOR, '/', $relative);

            if ($item->isDir()) {
                $zip->addEmptyDir($zipPathEntry);
            } else {
                $zip->addFile($path, $zipPathEntry);
            }
        }

        // Like the archives of GitHub.
        $zip->setArchiveComment($commit);
        $zip->close();
        $this->removeTree($tempRoot);

        return $zipPath;
    }

    private function removeTree(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            @unlink($path);
            return;
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST
        );

        foreach ($iterator as $item) {
            if ($item->isDir()) {
                @rmdir($item->getPathname());
            } else {
                @unlink($item->getPathname());
            }
        }

        @rmdir($path);
    }

    /**
     * @param array<int, string> $command
     */
    private function runOrFail(array $command, string $cwd): string
    {
        $result = $this->runCommand($command, $cwd);
        if ($result['code'] !== 0) {
            throw new \RuntimeException('Command failed: ' . implode(' ', $command) . ' | ' . $result['output']);
        }

        return trim($result['output']);
    }

    /**
     * @param array<int, string> $command
     * @return array{code: int, output: string}
     */
    private function runCommand(array $command, string $cwd): array
    {
        $escaped = implode(' ', array_map(static fn (string $part): string => escapeshellarg($part), $command));
        $full = 'cd ' . escapeshellarg($cwd) . ' && ' . $escaped . ' 2>&1';

        $output = [];
        $code = 0;
        exec($full, $output, $code);

        return [
            'code' => $code,
            'output' => implode("\n", $output),
        ];
    }
}
