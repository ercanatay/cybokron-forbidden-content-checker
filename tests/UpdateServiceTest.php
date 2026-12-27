<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Update\UpdateService;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Update\GitHubReleaseClient;
use ForbiddenChecker\Infrastructure\Update\ReleaseClientInterface;
use ForbiddenChecker\Infrastructure\Update\UpdateStateRepository;
use ForbiddenChecker\Infrastructure\Update\VersionComparator;

final class UpdateServiceTest extends TestCase
{
    public function run(): void
    {
        $this->testNoUpdateScenario();
        $this->testUpdateAvailableScenario();
        $this->testReleaseClientErrorScenario();
        $this->testInvalidLatestVersionScenario();
        $this->testApprovalNamesTheCommit();
        $this->testReleaseClientReturnsTheCommit();
    }

    private function testNoUpdateScenario(): void
    {
        [$stateRepo, $service] = $this->buildService(new FixedReleaseClient([
            'tag' => 'v3.0.0',
            'version' => '3.0.0',
        ]));

        $stateRepo->saveState(['installedVersion' => '3.0.0']);
        $state = $service->checkForUpdates(true, 1);

        $this->assertSame('idle', $state['status']);
        $this->assertSame('3.0.0', $state['latestVersion']);
    }

    private function testUpdateAvailableScenario(): void
    {
        [$stateRepo, $service] = $this->buildService(new FixedReleaseClient([
            'tag' => 'v99.0.0',
            'version' => '99.0.0',
        ]));

        $stateRepo->saveState(['installedVersion' => '1.0.0']);
        $state = $service->checkForUpdates(true, 1);

        $this->assertSame('update_available', $state['status']);
        $this->assertSame('99.0.0', $state['latestVersion']);
        $this->assertSame('v99.0.0', $state['latestTag']);
    }

    private function testReleaseClientErrorScenario(): void
    {
        [, $service] = $this->buildService(new ThrowingReleaseClient('simulated API failure'));

        $state = $service->checkForUpdates(true, 1);
        $this->assertSame('failed', $state['status']);
        $this->assertTrue(str_contains((string) $state['lastError'], 'simulated API failure'));
    }

    private function testInvalidLatestVersionScenario(): void
    {
        [, $service] = $this->buildService(new FixedReleaseClient([
            'tag' => 'v3.1.0-rc1',
            'version' => '3.1.0-rc1',
        ]));

        $state = $service->checkForUpdates(true, 1);
        $this->assertSame('failed', $state['status']);
        $this->assertTrue(str_contains((string) $state['lastError'], 'Invalid version payload'));
    }

    private function testApprovalNamesTheCommit(): void
    {
        $release = static fn (?string $commit): array => ['tag' => 'v99.0.0', 'version' => '99.0.0'] + ($commit === null ? [] : ['commit' => $commit]);
        $approve = function (UpdateService $service, ?string $commit = null): ?string {
            try {
                return (string) $service->approveUpdate('99.0.0', 1, $commit)['approvedCommit'];
            } catch (\RuntimeException) {
                return null;
            }
        };
        [$first, $moved] = [str_repeat('a', 40), str_repeat('b', 40)];

        $client = new FixedReleaseClient($release($first));
        [, $service] = $this->buildService($client);
        $service->checkForUpdates(true, 1);
        $this->assertSame(null, $approve($service, $moved), 'The commit the administrator saw must be the known one.');
        $this->assertSame($first, $approve($service, $first));
        $this->assertSame('approved', $service->checkForUpdates(true, 1)['status'], 'An unchanged tag keeps the approval.');

        $client->payload = $release($moved);
        $state = $service->checkForUpdates(true, 1);
        $this->assertSame(['update_available', null, null], [$state['status'], $state['approvedVersion'], $state['approvedCommit']], 'A moved tag needs a new approval.');

        foreach ([null, 'main', str_repeat('A', 40)] as $unusable) {
            $client->payload = $release($unusable);
            $service->checkForUpdates(true, 1);
            $this->assertSame(null, $approve($service), 'Without a commit nothing can be approved.');
        }
    }

    private function testReleaseClientReturnsTheCommit(): void
    {
        $client = new GitHubReleaseClient('a/b', null, new VersionComparator(), static fn (): array => ['v1.0.0' => 'x', 'v1.2.0' => 'y', 'v2.0.0-rc1' => 'z']);
        $this->assertSame(['tag' => 'v1.2.0', 'version' => '1.2.0', 'commit' => 'y'], $client->latestStableTag());
    }

    /**
     * @return array{0: UpdateStateRepository, 1: UpdateService}
     */
    private function buildService(ReleaseClientInterface $client): array
    {
        $dbPath = $this->tmpDir() . '/test-update-service-' . bin2hex(random_bytes(4)) . '.sqlite';
        @unlink($dbPath);

        $db = new Database($dbPath);
        $migrator = new Migrator($db->pdo(), dirname(__DIR__) . '/database/schema.sql');
        $migrator->migrate();

        $stateRepo = new UpdateStateRepository($db->pdo());
        $logger = new Logger($this->tmpDir() . '/test-update-service.log', true);

        // Own project root, so the suite never takes the real storage/updater.lock.
        $projectRoot = $this->tmpDir() . '/update-service';
        @mkdir($projectRoot, 0775, true);
        copy(dirname(__DIR__) . '/VERSION', $projectRoot . '/VERSION');

        $service = new UpdateService(
            $stateRepo,
            $client,
            new VersionComparator(),
            $logger,
            $db->pdo(),
            $projectRoot,
            true,
            0,
            true
        );

        return [$stateRepo, $service];
    }
}

final class FixedReleaseClient implements ReleaseClientInterface
{
    /**
     * @param array{tag: string, version: string, commit?: string}|null $payload
     */
    public function __construct(public ?array $payload)
    {
    }

    public function latestStableTag(): ?array
    {
        return $this->payload;
    }
}

final class ThrowingReleaseClient implements ReleaseClientInterface
{
    public function __construct(private readonly string $message)
    {
    }

    public function latestStableTag(): ?array
    {
        throw new \RuntimeException($this->message);
    }
}
