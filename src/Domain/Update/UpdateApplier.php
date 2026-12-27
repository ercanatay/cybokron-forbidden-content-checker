<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Update;

use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Update\CodeSwap;
use ForbiddenChecker\Infrastructure\Update\CommandRunner;
use ForbiddenChecker\Infrastructure\Update\GitHubReleaseClient;
use ForbiddenChecker\Infrastructure\Update\UpdateStateRepository;
use ForbiddenChecker\Infrastructure\Update\VersionComparator;
use Closure;
use FilesystemIterator;
use PDO;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ZipArchive;

/**
 * Installs exactly the commit that was approved.
 *
 * A git repository is updated by git only; everything git refuses stops the update. Installations
 * without git use the archive of the commit. The database is backed up but never written back: other
 * processes have it open, and schema changes only add to it.
 */
final class UpdateApplier
{
    private const WORK_PREFIX = '.fcc-update-';
    private const KEPT_BACKUPS = 5;

    /** @var (Closure(): void)|null Takes the update back; set before the first change to the code */
    private ?Closure $undo = null;
    private ?string $workDir = null;

    /**
     * @param callable(string, string, string, ?string): void|null $zipFetcher
     */
    public function __construct(
        private readonly UpdateStateRepository $stateRepository,
        private readonly CommandRunner $commandRunner,
        private readonly VersionComparator $versionComparator,
        private readonly Logger $logger,
        private readonly PDO $pdo,
        private readonly string $projectRoot,
        private readonly string $dbPath,
        private readonly bool $enabled,
        private readonly bool $allowZipFallback,
        private readonly string $updateRepo,
        private readonly string $updateRemote,
        private readonly string $updateBranch,
        private readonly ?string $githubToken,
        private readonly ?Closure $zipFetcher = null
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function applyApprovedUpdate(?int $actorUserId = null): array
    {
        if (!$this->enabled) {
            return $this->stateRepository->getState();
        }

        return $this->withLock(function () use ($actorUserId): array {
            $state = $this->stateRepository->getState();
            $installedVersion = $this->readInstalledVersion();
            $state['installedVersion'] = $installedVersion;

            $approvedVersion = $this->versionComparator->normalize((string) ($state['approvedVersion'] ?? ''));
            if ($approvedVersion === null) {
                $this->stateRepository->saveState($state);
                return $state;
            }

            $latestVersion = $this->versionComparator->normalize((string) ($state['latestVersion'] ?? ''));
            if ($latestVersion !== null && $latestVersion !== $approvedVersion) {
                throw new \RuntimeException('Approved version does not match latest pending version.');
            }

            $runningJobs = $this->countActiveScanJobs();
            if ($runningJobs > 0) {
                $state['status'] = 'failed';
                $state['lastError'] = 'Cannot apply update while scan jobs are active.';
                $this->stateRepository->saveState($state);

                $this->logger->warning('Update apply aborted due to active scan jobs.', ['activeJobs' => $runningJobs]);
                throw new \RuntimeException('Cannot apply update while scan jobs are active.');
            }

            $commit = (string) ($state['approvedCommit'] ?? '');
            if (!GitHubReleaseClient::isCommit($commit)) {
                // Approvals of earlier versions name a version only, whose content may have changed since.
                $state['status'] = 'failed';
                $state['lastError'] = 'The approval does not name a commit. Check for updates and approve again.';
                UpdateService::clearApproval($state);
                $this->stateRepository->saveState($state);
                throw new \RuntimeException($state['lastError']);
            }

            $targetTag = $this->resolveTargetTag($state, $approvedVersion);
            $state['status'] = 'applying';
            $state['lastError'] = null;
            $state['rollbackMeta'] = null;
            $this->stateRepository->saveState($state);

            $this->audit($actorUserId, 'update.apply.started', [
                'approvedVersion' => $approvedVersion,
                'targetTag' => $targetTag,
                'commit' => $commit,
            ]);

            $backupMeta = [];
            $transport = null;
            $this->undo = null;
            $this->workDir = null;
            // The web server may run as another user and must be able to read the code.
            $umask = umask(0022);

            try {
                $git = $this->captureGitMeta();
                $transport = $git === null ? 'zip' : 'git';
                if ($git === null && !$this->allowZipFallback) {
                    throw new \RuntimeException('This installation is no git repository, and updates from a zip archive are disabled.');
                }

                $backupMeta = $this->prepareBackups($approvedVersion, $targetTag) + ['commit' => $commit];

                if ($git !== null) {
                    $this->applyViaGit($targetTag, $commit, $git);
                } else {
                    $this->applyViaZip($approvedVersion, $commit, (string) $backupMeta['codeSnapshotPath']);
                }

                $this->runPostApplyValidation();

                $updatedVersion = $this->readInstalledVersion();
                if ($updatedVersion !== $approvedVersion) {
                    throw new \RuntimeException('The installed version is ' . $updatedVersion . ', not the approved ' . $approvedVersion . '.');
                }

                $state = $this->stateRepository->getState();
                $state['installedVersion'] = $updatedVersion;
                $state['status'] = 'applied';
                $state['lastApplyAt'] = gmdate('c');
                $state['lastError'] = null;
                $state['lastTransport'] = $transport;
                $state['rollbackMeta'] = $backupMeta;
                UpdateService::clearApproval($state);
                $state['latestVersion'] = $updatedVersion;
                $state['latestTag'] = 'v' . $updatedVersion;
                $state['latestCommit'] = $commit;
                $this->stateRepository->saveState($state);

                $this->audit($actorUserId, 'update.apply.succeeded', [
                    'approvedVersion' => $approvedVersion,
                    'installedVersion' => $updatedVersion,
                    'transport' => $transport,
                ]);

                return $state;
            } catch (\Throwable $e) {
                // null: the code was never touched, so there is nothing to take back.
                $rollbackSucceeded = null;
                $rollbackError = null;

                if ($this->undo !== null) {
                    try {
                        ($this->undo)();
                        $rollbackSucceeded = true;
                    } catch (\Throwable $rollbackException) {
                        $rollbackSucceeded = false;
                        $rollbackError = $rollbackException->getMessage();
                    }
                }

                $state = $this->stateRepository->getState();
                $state['installedVersion'] = $this->readInstalledVersion();
                $state['status'] = $rollbackSucceeded === true ? 'rolled_back' : 'failed';
                $state['lastApplyAt'] = gmdate('c');
                $state['lastError'] = $e->getMessage();
                $state['lastTransport'] = $transport;
                $state['rollbackMeta'] = array_replace($backupMeta, [
                    'rollbackSucceeded' => $rollbackSucceeded,
                    'rollbackError' => $rollbackError,
                ]);
                // A scheduled run must not try the same failing update again and again.
                UpdateService::clearApproval($state);
                $this->stateRepository->saveState($state);

                $this->audit($actorUserId, 'update.apply.failed', [
                    'error' => $e->getMessage(),
                    'transport' => $transport,
                    'rollbackSucceeded' => $rollbackSucceeded,
                ]);

                if ($rollbackSucceeded === true) {
                    $this->audit($actorUserId, 'update.rollback.succeeded', [
                        'transport' => $transport,
                    ]);
                } elseif ($rollbackSucceeded === false) {
                    $this->audit($actorUserId, 'update.rollback.failed', [
                        'transport' => $transport,
                        'error' => $rollbackError,
                    ]);
                }

                throw new \RuntimeException('Update apply failed: ' . $e->getMessage(), 0, $e);
            } finally {
                umask($umask);
                // After a failed rollback it may hold the only complete copy of the old code.
                if ($this->workDir !== null && ($rollbackSucceeded ?? true) !== false) {
                    CodeSwap::removeTree($this->workDir);
                }
            }
        });
    }

    private function resolveTargetTag(array $state, string $approvedVersion): string
    {
        $latestTag = (string) ($state['latestTag'] ?? '');
        if ($this->versionComparator->isStableTag($latestTag)) {
            $latestTagVersion = $this->versionComparator->versionFromTag($latestTag);
            if ($latestTagVersion === $approvedVersion) {
                return $latestTag;
            }
        }

        return 'v' . $approvedVersion;
    }

    /**
     * @return array<string, mixed>
     */
    private function prepareBackups(string $approvedVersion, string $targetTag): array
    {
        $backupDir = $this->projectRoot . '/storage/backups/updater';
        if (!is_dir($backupDir)) {
            mkdir($backupDir, 0700, true);
        }

        $stamp = gmdate('Ymd_His') . '_' . bin2hex(random_bytes(4));
        $dbBackupPath = $backupDir . '/checker-' . $stamp . '.sqlite';
        $codeSnapshotPath = $backupDir . '/code-' . $stamp . '.zip';

        // A consistent copy, also while other processes write; copying the file would miss the
        // write-ahead log.
        $this->pdo->prepare('VACUUM INTO ?')->execute([$dbBackupPath]);
        $this->createCodeSnapshot($codeSnapshotPath);
        chmod($dbBackupPath, 0600);
        chmod($codeSnapshotPath, 0600);

        // The names start with the time.
        foreach (['checker-*.sqlite', 'code-*.zip'] as $pattern) {
            foreach (array_slice(array_reverse(glob($backupDir . '/' . $pattern) ?: []), self::KEPT_BACKUPS) as $outdated) {
                @unlink($outdated);
            }
        }

        return [
            'createdAt' => gmdate('c'),
            'approvedVersion' => $approvedVersion,
            'targetTag' => $targetTag,
            'dbBackupPath' => $dbBackupPath,
            'codeSnapshotPath' => $codeSnapshotPath,
        ];
    }

    /**
     * @return array{head: string, branch: string|null, updateBranchHead: string|null}|null null for an installation without git
     */
    private function captureGitMeta(): ?array
    {
        if (!file_exists($this->projectRoot . '/.git')) {
            return null;
        }

        // From here on any problem stops the update. Replacing the files of a repository by an
        // archive would bypass what git refuses.
        $topLevel = $this->git(['rev-parse', '--show-toplevel'], 'Unable to read the git repository.');
        if (!$this->isGitRepositoryRoot($topLevel)) {
            throw new \RuntimeException('Unable to read the git repository: unexpected root ' . $topLevel . '.');
        }
        if ($this->git(['status', '--porcelain'], 'Unable to inspect git working tree status.') !== '') {
            throw new \RuntimeException('Git working tree is not clean; refusing to apply update.');
        }

        $branch = $this->git(['branch', '--show-current'], 'Unable to resolve the current git branch.');
        $updateBranch = $this->commandRunner->run(['git', 'rev-parse', '--verify', '--quiet', 'refs/heads/' . $this->updateBranch], $this->projectRoot, 20);

        return [
            'head' => $this->git(['rev-parse', 'HEAD'], 'Unable to resolve current git HEAD before update.'),
            'branch' => $branch !== '' ? $branch : null,
            'updateBranchHead' => $updateBranch['exitCode'] === 0 ? trim($updateBranch['stdout']) : null,
        ];
    }

    private function isGitRepositoryRoot(string $topLevelPath): bool
    {
        if ($topLevelPath === '') {
            return false;
        }

        $resolvedProjectRoot = realpath($this->projectRoot);
        $resolvedTopLevel = realpath($topLevelPath);
        if ($resolvedProjectRoot === false || $resolvedTopLevel === false) {
            return false;
        }

        $normalizedProjectRoot = $this->normalizePath($resolvedProjectRoot);
        $normalizedTopLevel = $this->normalizePath($resolvedTopLevel);

        if (DIRECTORY_SEPARATOR === '\\') {
            return strtolower($normalizedProjectRoot) === strtolower($normalizedTopLevel);
        }

        return $normalizedProjectRoot === $normalizedTopLevel;
    }

    private function normalizePath(string $path): string
    {
        $normalized = str_replace('\\', '/', $path);
        $trimmed = rtrim($normalized, '/');

        return $trimmed === '' ? '/' : $trimmed;
    }

    /**
     * @param array{head: string, branch: string|null, updateBranchHead: string|null} $before
     */
    private function applyViaGit(string $targetTag, string $commit, array $before): void
    {
        // Only this tag, and never over an existing one: git refuses a tag that was moved.
        $ref = 'refs/tags/' . $targetTag;
        $this->git(['fetch', '--no-tags', $this->updateRemote, $ref . ':' . $ref], 'Failed to fetch the release tag.', 90);
        $fetched = $this->git(['rev-parse', '--verify', $ref . '^{commit}'], 'Failed to resolve the release tag.');
        if ($fetched !== $commit) {
            throw new \RuntimeException('Tag ' . $targetTag . ' points to ' . $fetched . ', but ' . $commit . ' was approved.');
        }

        $this->undo = function () use ($before): void {
            // The working tree was clean, so there are only changes of the update.
            $this->git(['reset', '--hard', ...($before['updateBranchHead'] !== null && $this->currentBranch() === $this->updateBranch ? [$before['updateBranchHead']] : [])], 'Rollback failed while resetting git HEAD.', 60);
            $this->git(['checkout', ...($before['branch'] !== null ? [$before['branch']] : ['--detach', $before['head']])], 'Rollback failed while checking out the previous branch.', 60);
            if ($this->git(['rev-parse', 'HEAD'], 'Rollback check failed.') !== $before['head']
                || $this->git(['status', '--porcelain', '--untracked-files=no'], 'Rollback check failed.') !== '') {
                throw new \RuntimeException('The rollback did not restore commit ' . $before['head'] . '.');
            }
        };

        $this->git(['checkout', $this->updateBranch], 'Failed to checkout update branch.', 60);
        $this->git(['merge', '--ff-only', $commit], 'Failed to fast-forward to the approved commit.', 60);
        if ($this->git(['rev-parse', 'HEAD'], 'Unable to resolve git HEAD after the update.') !== $commit) {
            throw new \RuntimeException('Branch ' . $this->updateBranch . ' has commits that are not part of the release.');
        }
    }

    private function currentBranch(): string
    {
        return $this->git(['branch', '--show-current'], 'Unable to resolve the current git branch.');
    }

    /**
     * Prepares and checks the new code next to the old one, then exchanges them.
     */
    private function applyViaZip(string $version, string $commit, string $snapshotPath): void
    {
        if (!class_exists(ZipArchive::class)) {
            throw new \RuntimeException('ZipArchive extension is required for zip fallback updates.');
        }

        // Inside the project, because entries can only be renamed within one file system.
        $this->workDir = $this->projectRoot . '/' . self::WORK_PREFIX . bin2hex(random_bytes(6));
        foreach (['', '/new', '/old'] as $directory) {
            if (!mkdir($this->workDir . $directory, 0700)) {
                throw new \RuntimeException('Unable to create the update directory.');
            }
        }

        $zipPath = $this->workDir . '/release.zip';
        $this->downloadReleaseZip($commit, $zipPath);
        $newRoot = $this->extract($zipPath, $this->workDir . '/new', $commit);
        $this->checkCode($newRoot);
        $newVersion = $this->versionComparator->normalize((string) @file_get_contents($newRoot . '/VERSION'));
        if ($newVersion !== $version) {
            throw new \RuntimeException('The archive contains version ' . ($newVersion ?? 'unknown') . ', not the approved ' . $version . '.');
        }

        $swap = new CodeSwap($this->projectRoot, $this->isPreserved(...));
        $manifest = $swap->manifest();
        $this->undo = function () use ($swap, $manifest, $snapshotPath): void {
            try {
                $swap->undo();
            } catch (\Throwable $e) {
                $this->logger->error('Moving the old code back failed, using the snapshot.', ['error' => $e->getMessage()]);
            }
            if ($swap->manifest() !== $manifest) {
                $this->restoreCodeSnapshot($snapshotPath);
            }
            if ($swap->manifest() !== $manifest) {
                throw new \RuntimeException('The rollback did not restore all files. Snapshot: ' . $snapshotPath);
            }
        };
        $swap->replace($newRoot, $this->workDir . '/old');
    }

    /**
     * @param string|null $commit GitHub writes the commit into the comment of an archive
     * @return string The single top-level directory of the archive
     */
    private function extract(string $zipPath, string $destination, ?string $commit = null): string
    {
        $zip = new ZipArchive();
        if ($zip->open($zipPath) !== true) {
            throw new \RuntimeException('Unable to open zip archive ' . $zipPath . '.');
        }

        try {
            if ($commit !== null && $zip->getArchiveComment() !== $commit) {
                throw new \RuntimeException('The archive does not belong to the approved commit ' . $commit . '.');
            }
            if (!$zip->extractTo($destination)) {
                throw new \RuntimeException('Unable to extract zip archive ' . $zipPath . '.');
            }
        } finally {
            $zip->close();
        }

        return $this->detectExtractedRoot($destination);
    }

    private function downloadReleaseZip(string $commit, string $destination): void
    {
        if (is_callable($this->zipFetcher)) {
            ($this->zipFetcher)($this->updateRepo, $commit, $destination, $this->githubToken);
            if (!is_file($destination) || filesize($destination) === 0) {
                throw new \RuntimeException('Custom zip fetcher did not produce a valid archive file.');
            }

            return;
        }

        $repoPath = implode('/', array_map('rawurlencode', explode('/', $this->updateRepo)));
        $url = sprintf('https://github.com/%s/archive/%s.zip', $repoPath, $commit);

        $ch = curl_init($url);
        if ($ch === false) {
            throw new \RuntimeException('Unable to initialize cURL for release zip download.');
        }

        $fp = fopen($destination, 'wb');
        if ($fp === false) {
            curl_close($ch);
            throw new \RuntimeException('Unable to open destination file for release zip download.');
        }

        $headers = [
            'Accept: application/octet-stream',
            'User-Agent: CybokronForbiddenContentChecker-Updater/1.0',
        ];
        if ($this->githubToken !== null && $this->githubToken !== '') {
            $headers[] = 'Authorization: Bearer ' . $this->githubToken;
        }

        curl_setopt_array($ch, [
            CURLOPT_FILE => $fp,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_PROTOCOLS_STR => 'https',
            CURLOPT_REDIR_PROTOCOLS_STR => 'https',
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 60,
            CURLOPT_HTTPHEADER => $headers,
        ]);

        $ok = curl_exec($ch);
        $statusCode = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $error = curl_error($ch);

        curl_close($ch);
        fclose($fp);

        if ($ok === false || $statusCode < 200 || $statusCode >= 300) {
            @unlink($destination);
            $detail = $error !== '' ? $error : ('HTTP ' . $statusCode);
            throw new \RuntimeException('Release zip download failed: ' . $detail);
        }
    }

    /** @throws \RuntimeException when essential files are missing or no valid PHP */
    private function checkCode(string $root): void
    {
        foreach (['/public/index.php', '/src/bootstrap.php', '/src/App.php'] as $file) {
            if (!is_file($root . $file)) {
                throw new \RuntimeException('Missing critical file after update: ' . $file);
            }

            $result = $this->commandRunner->run([PHP_BINARY, '-l', $root . $file], $root, 30);
            if ($result['exitCode'] !== 0) {
                throw new \RuntimeException('PHP lint failed for ' . $file . ': ' . trim($result['stderr'] . ' ' . $result['stdout']));
            }
        }
    }

    private function runPostApplyValidation(): void
    {
        $this->checkCode($this->projectRoot);

        $testCommand = [PHP_BINARY, $this->projectRoot . '/tests/run.php'];
        $testRes = $this->commandRunner->run($testCommand, $this->projectRoot, 300);
        if ($testRes['exitCode'] !== 0) {
            throw new \RuntimeException('Post-update test suite failed: ' . trim($testRes['stderr'] . ' ' . $testRes['stdout']));
        }
    }

    /**
     * Second way back, if the old code cannot be moved to where it was.
     */
    private function restoreCodeSnapshot(string $snapshotPath): void
    {
        foreach (['/snapshot', '/broken'] as $directory) {
            if (!mkdir($this->workDir . $directory, 0700)) {
                throw new \RuntimeException('Unable to create the rollback directory. Snapshot: ' . $snapshotPath);
            }
        }

        $source = $this->extract($snapshotPath, $this->workDir . '/snapshot');
        (new CodeSwap($this->projectRoot, $this->isPreserved(...)))->replace($source, $this->workDir . '/broken');
    }

    private function createCodeSnapshot(string $destinationPath): void
    {
        $zip = new ZipArchive();
        $opened = $zip->open($destinationPath, ZipArchive::CREATE | ZipArchive::OVERWRITE);
        if ($opened !== true) {
            throw new \RuntimeException('Unable to create code snapshot archive.');
        }

        $snapshotRoot = 'snapshot';
        $zip->addEmptyDir($snapshotRoot);

        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($this->projectRoot, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::SELF_FIRST
        );

        foreach ($iterator as $item) {
            $path = $item->getPathname();
            $relative = ltrim(substr($path, strlen($this->projectRoot)), DIRECTORY_SEPARATOR);
            if ($relative === '') {
                continue;
            }

            if ($this->isPreserved(explode('/', str_replace('\\', '/', $relative))[0])) {
                continue;
            }

            $zipPath = $snapshotRoot . '/' . str_replace(DIRECTORY_SEPARATOR, '/', $relative);
            if ($item->isDir()) {
                $zip->addEmptyDir($zipPath);
                continue;
            }

            $zip->addFile($path, $zipPath);
        }

        if (!$zip->close()) {
            throw new \RuntimeException('Unable to write code snapshot archive.');
        }
    }

    private function detectExtractedRoot(string $extractRoot): string
    {
        $entries = [];
        foreach (new FilesystemIterator($extractRoot, FilesystemIterator::SKIP_DOTS) as $item) {
            $entries[] = $item->getPathname();
        }

        if (count($entries) !== 1 || !is_dir($entries[0])) {
            throw new \RuntimeException('Unexpected archive layout while extracting update package.');
        }

        return $entries[0];
    }

    /** Data, configuration and the update itself stay where they are. */
    private function isPreserved(string $topLevelName): bool
    {
        $dbPath = $this->resolvePath($this->dbPath);
        $root = $this->projectRoot . '/';

        return in_array($topLevelName, ['.git', 'storage', '.env', '.env.local'], true)
            || str_starts_with($topLevelName, self::WORK_PREFIX)
            || (str_starts_with($dbPath, $root) && $topLevelName === explode('/', substr($dbPath, strlen($root)))[0]);
    }

    private function readInstalledVersion(): string
    {
        $versionPath = $this->projectRoot . '/VERSION';
        if (!is_file($versionPath)) {
            return '0.0.0';
        }

        $raw = trim((string) file_get_contents($versionPath));
        $normalized = $this->versionComparator->normalize($raw);

        return $normalized ?? '0.0.0';
    }

    private function resolvePath(string $path): string
    {
        if (str_starts_with($path, '/')) {
            return $path;
        }

        if (preg_match('/^[A-Za-z]:[\\\\\/]/', $path) === 1) {
            return $path;
        }

        return $this->projectRoot . '/' . ltrim($path, '/');
    }

    private function countActiveScanJobs(): int
    {
        return (int) $this->pdo->query("SELECT COUNT(1) FROM scan_jobs WHERE status IN ('queued', 'running')")->fetchColumn();
    }

    /**
     * @param array<int, string> $arguments
     */
    private function git(array $arguments, string $errorPrefix, int $timeoutSec = 20): string
    {
        $result = $this->commandRunner->run(['git', ...$arguments], $this->projectRoot, $timeoutSec);
        if ($result['exitCode'] !== 0) {
            throw new \RuntimeException($errorPrefix . ' ' . trim($result['stderr'] . "\n" . $result['stdout']));
        }

        return trim($result['stdout']);
    }

    /**
     * @param array<string, mixed> $details
     */
    private function audit(?int $userId, string $event, array $details): void
    {
        $stmt = $this->pdo->prepare(
            "INSERT INTO audit_logs (user_id, event, details_json, created_at)
             VALUES (:user_id, :event, :details_json, datetime('now'))"
        );

        $stmt->execute([
            ':user_id' => $userId,
            ':event' => $event,
            ':details_json' => json_encode($details, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
        ]);
    }

    /**
     * @template T
     * @param callable(): T $callback
     * @return T
     */
    private function withLock(callable $callback): mixed
    {
        $lockPath = $this->projectRoot . '/storage/updater.lock';
        $dir = dirname($lockPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0775, true);
        }

        $handle = fopen($lockPath, 'c+');
        if ($handle === false) {
            throw new \RuntimeException('Unable to open updater lock file.');
        }

        if (!flock($handle, LOCK_EX | LOCK_NB)) {
            fclose($handle);
            throw new \RuntimeException('Updater is locked by another process.');
        }

        try {
            return $callback();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
