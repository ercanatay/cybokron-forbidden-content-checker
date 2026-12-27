<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\App;
use ForbiddenChecker\Config;
use ForbiddenChecker\Domain\Scan\DomainPolicy;

/**
 * Runs the real scan, schedule, sitemap and webhook code against a local fixture site.
 */
final class ScanPipelineTest extends TestCase
{
    private App $app;
    private string $site;
    private string $webhookLog;

    public function run(): void
    {
        $this->webhookLog = $this->tmpDir() . '/webhook.log';
        $router = $this->tmpDir() . '/site.php';
        file_put_contents($router, $this->fixtureSite());
        $this->site = $this->startServer($router, $this->tmpDir());
        $this->app = $this->createApp(true);

        $this->testKeywordMatching();
        $this->testOptionsAndProfiles();
        $this->testPageTargets();
        $this->testBlockedSiteIsNotReportedClean();
        $this->testInvalidRegexIsRejected();
        $this->testCancellationAndRecovery();
        $this->testOversizedAnswerEndsTheJob();
        $this->testJobIsGivenUpAfterRepeatedInterruptions();
        $this->testSyncJobsAreNotQueued();
        $this->testSchedules();
        $this->testCircuitBreakerUsesUtc();
        $this->testDomainPolicyCoversEveryRequest();
        $this->testSitemapRedirect();
        $this->testWebhook();
        $this->testPrivateNetworkIsBlocked();
    }

    private function testKeywordMatching(): void
    {
        $scan = $this->scan(['keywords' => ['bahis', 'казино', 'çevrim', 'online casino', 'kaçak']]);
        $titles = array_column($this->app->scan()->getScanResults((int) $scan['id']), 'title', 'keyword');

        $this->assertSame('completed', $scan['status']);
        $this->assertSame('BAHİS Siteleri', $titles['bahis'] ?? null, 'Turkish dotted capital I should match.');
        $this->assertSame('КАЗИНО', $titles['казино'] ?? null, 'Non-ASCII upper case should match.');
        $this->assertSame('ÇEVRİM Şartı', $titles['çevrim'] ?? null);
        $this->assertSame('Online Casino', $titles['online casino'] ?? null, 'Line breaks inside link text should not hide a match.');
        $this->assertSame(false, isset($titles['kaçak']));

        $scan = $this->scan(['keywords' => ['bah[iı]s|казино/x?'], 'keywordMode' => 'regex']);
        $this->assertSame('completed', $scan['status']);
        $this->assertSame(0, (int) $this->scan(['keywords' => ['mailme']])['match_count'], 'mailto: links are not pages.');
    }

    private function testOptionsAndProfiles(): void
    {
        $this->assertSame(5, (int) $this->scan(['keywords' => ['item']])['match_count'], 'Configured default limit.');
        $this->assertSame(8, (int) $this->scan(['keywords' => ['item'], 'maxResultsPerKeyword' => 8])['match_count'], 'maxResultsPerKeyword should be honoured.');

        $this->app->pdo()->exec("INSERT INTO scan_profiles (id, name, keywords_json, options_json, created_by, created_at)
            VALUES (1, 'p', '[\"item\"]', '{\"maxResultsPerKeyword\":2}', 1, datetime('now'))");
        $scan = $this->scan(['scanProfileId' => 1]);
        $this->assertSame(['item'], $scan['keywords'], 'The built-in default keyword must not leak into a profile.');
        $this->assertSame(2, (int) $scan['match_count']);
        $this->assertThrows(fn () => $this->scan(['scanProfileId' => 99]), 'Scan profile not found.');
    }

    private function testPageTargets(): void
    {
        $scan = $this->scan(['targets' => [$this->site . '/deep/page/'], 'keywords' => ['hidden']]);
        $rows = $this->app->scan()->getScanResults((int) $scan['id']);
        $this->assertSame($this->site . '/deep/page/offer', $rows[0]['url'], 'The given page itself should be scanned.');
        $this->assertSame('failed', $this->scan(['targets' => [$this->site . '/missing'], 'keywords' => ['hidden']])['status']);
        $this->resetCircuit();
    }

    private function testBlockedSiteIsNotReportedClean(): void
    {
        file_put_contents($this->tmpDir() . '/blocked', '1');
        $scan = $this->scan(['keywords' => ['bahis']]);
        unlink($this->tmpDir() . '/blocked');
        $this->assertSame('failed', $scan['status'], 'HTTP 403 must not look like a clean result.');
        $this->resetCircuit();
    }

    private function testInvalidRegexIsRejected(): void
    {
        $this->assertThrows(fn () => $this->scan(['keywords' => ['cas(ino'], 'keywordMode' => 'regex']), 'Invalid regular expression: cas(ino');
    }

    private function testCancellationAndRecovery(): void
    {
        $scans = $this->app->scan();
        $queue = $this->app->queue();
        $pdo = $this->app->pdo();

        $job = $scans->createScanJob(1, ['targets' => [$this->site], 'keywords' => ['item']]);
        $this->assertSame('queued', $job['status']);
        $id = (int) $job['id'];
        $this->assertSame($id, (int) $queue->claimNext('crashed')['id']);

        // The worker died after storing a partial result.
        $pdo->exec("INSERT INTO scan_results (scan_job_id, target, status, fetch_details_json, created_at) VALUES ($id, 'partial', 'completed', '[]', datetime('now'))");
        $this->assertSame(0, $queue->recoverStaleJobs());
        $pdo->exec("UPDATE scan_jobs SET updated_at = datetime('now', '-1 hour') WHERE id = $id");
        $this->assertSame(1, $queue->recoverStaleJobs());
        $queue->claimNext('second');
        $this->assertSame('completed', $scans->processScanJob($id)['status']);
        $this->assertSame([$this->site], array_values(array_unique(array_column($scans->getScanResults($id), 'target'))), 'Interrupted output should be replaced.');

        $this->assertSame(false, $queue->markCancelled($id), 'A finished scan cannot be cancelled.');
        $this->assertSame('completed', $scans->getScanJob($id)['status']);

        // Cancelling from another process while the first of two targets is being fetched.
        $job = $scans->createScanJob(1, ['targets' => [$this->site . '/cancel/' . basename($this->tmpDir()), $this->site], 'keywords' => ['item']]);
        file_put_contents($this->tmpDir() . '/cancel-id', (string) $job['id']);
        $done = $scans->processScanJob((int) $job['id']);
        $this->assertSame('cancelled', $done['status'], 'A cancelled running job must stay cancelled.');
        $this->assertSame(1, (int) $done['completed_count'] + (int) $done['partial_count'], 'Remaining targets should be skipped.');
    }

    /** 160 MB behind a small compressed answer; the worker has less memory than that. */
    private function testOversizedAnswerEndsTheJob(): void
    {
        $scans = $this->app->scan();
        $large = (int) $scans->createScanJob(1, ['targets' => [$this->site . '/bomb'], 'keywords' => ['item']])['id'];
        $normal = (int) $scans->createScanJob(1, ['targets' => [$this->site], 'keywords' => ['item']])['id'];
        foreach ([$large, $normal] as $id) {
            $process = proc_open(
                [PHP_BINARY, '-d', 'memory_limit=64M', dirname(__DIR__) . '/bin/worker.php', '--once'],
                [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']],
                $pipes,
                null,
                ['FCC_DB_PATH' => $this->tmpDir() . '/pipeline-open/storage/checker.sqlite', 'FCC_LOG_FILE' => $this->tmpDir() . '/bomb.log', 'FCC_ALLOW_PRIVATE_NETWORK' => '1', 'FCC_MAX_RETRIES' => '0'] + getenv()
            );
            $this->assertSame(0, proc_close($process), 'The worker must survive.');
            $this->assertTrue(in_array($scans->getScanJob($id)['status'], ['completed', 'failed', 'partial'], true), 'The job must end.');
        }
        $this->assertTrue(str_contains((string) $scans->getScanResults($large)[0]['error_message'], 'RESPONSE_TOO_LARGE'));
        $this->assertSame('completed', $scans->getScanJob($normal)['status']);
        $this->resetCircuit();
    }

    private function testJobIsGivenUpAfterRepeatedInterruptions(): void
    {
        $queue = $this->app->queue();
        $pdo = $this->app->pdo();
        $id = (int) $this->app->scan()->createScanJob(1, ['targets' => [$this->site, $this->site . '/b', $this->site . '/c'], 'keywords' => ['item']])['id'];

        for ($attempt = 1; $attempt <= 3; $attempt++) {
            $this->assertSame($id, (int) ($queue->claimNext('w')['id'] ?? 0), 'Attempt ' . $attempt);
            $pdo->exec("UPDATE scan_jobs SET updated_at = datetime('now', '-1 hour') WHERE id = $id");
            if ($attempt === 3) {
                $pdo->exec("INSERT INTO scan_results (scan_job_id, target, status, fetch_details_json, created_at) VALUES ($id, 'first', 'completed', '[]', datetime('now'))");
            }
            $this->assertSame($attempt < 3 ? 1 : 0, $queue->recoverStaleJobs());
        }

        $this->assertSame(null, $queue->claimNext('w'), 'A job must not be tried forever.');
        $job = $this->app->scan()->getScanJob($id);
        $this->assertSame(['failed', 1, 2], [$job['status'], (int) $job['completed_count'], (int) $job['failed_count']]);
        $last = $this->app->scan()->getScanResults($id)[1];
        $this->assertSame(['worker_interrupted', $this->site . '/b'], [$last['error_code'], $last['target']], 'The result names the target that failed.');
    }

    private function testSyncJobsAreNotQueued(): void
    {
        $job = $this->app->scan()->createScanJob(1, ['targets' => [$this->site], 'sync' => true]);
        $this->assertSame(null, $this->app->queue()->claimNext('worker'), 'The worker must not pick up synchronous jobs.');
        $this->assertSame('completed', $this->app->scan()->processScanJob((int) $job['id'])['status']);
    }

    private function testSchedules(): void
    {
        $schedules = $this->app->schedules();
        $pdo = $this->app->pdo();
        $base = ['name' => 's', 'targets' => [$this->site], 'keywords' => ['bahis']];

        $this->assertThrows(fn () => $schedules->createSchedule(1, $base + ['cron' => 'a b c d e']));
        $schedule = $schedules->createSchedule(1, $base + ['cron' => '0 3 * * *']);
        $this->assertSame('03:00:00', substr((string) $schedule['next_run_at'], 11), 'Cron expressions should be evaluated.');
        $this->assertSame([], $schedules->runDueSchedules());

        $broken = $schedules->createSchedule(1, ['name' => 'broken', 'targets' => ['not a url'], 'keywords' => ['x'], 'cron' => 'daily']);
        $pdo->exec("UPDATE scheduled_scans SET next_run_at = datetime('now', '-1 minute')");

        $results = array_column($schedules->runDueSchedules(), 'status', 'schedule_id');
        $this->assertSame('completed', $results[(int) $schedule['id']]);
        $this->assertSame('error', $results[(int) $broken['id']]);
        $this->assertSame([], $schedules->runDueSchedules(), 'Neither a finished nor a failed schedule should run again before its next slot.');
        $this->assertTrue((int) $schedules->getSchedule((int) $schedule['id'])['last_scan_job_id'] > 0);
    }

    private function testCircuitBreakerUsesUtc(): void
    {
        $timezone = date_default_timezone_get();
        date_default_timezone_set('Europe/Istanbul');
        $this->app->pdo()->exec("INSERT OR REPLACE INTO domain_circuit (domain, failure_count, open_until) VALUES ('127.0.0.1', 3, datetime('now', '+5 minutes'))");
        $status = $this->scan(['keywords' => ['bahis']])['status'];
        date_default_timezone_set($timezone);
        $this->resetCircuit();
        $this->assertSame('cancelled', $status, 'An open circuit should block regardless of the PHP time zone.');
    }

    /** "localhost" is the forbidden site; it is the same server under another name. */
    private function testDomainPolicyCoversEveryRequest(): void
    {
        $pdo = $this->app->pdo();
        $forbidden = str_replace('127.0.0.1', 'localhost', $this->site);
        $visited = function (): bool {
            $log = $this->tmpDir() . '/hosts';
            $hosts = is_file($log) ? (string) file_get_contents($log) : '';
            @unlink($log);
            return str_contains($hosts, 'localhost');
        };
        $visited();
        file_put_contents($this->tmpDir() . '/elsewhere', $forbidden);

        // rel=next must stay on the site, with or without a policy.
        $this->scan(['targets' => [$this->site . '/'], 'keywords' => ['paged'], 'maxPages' => 3]);
        $this->assertSame(false, $visited(), 'The next page of a site is not on another site.');

        foreach ([['deny', 'localhost'], ['allow', $this->site]] as [$type, $entry]) {
            $pdo->prepare("INSERT INTO domain_policies (list_type, domain, created_by, created_at) VALUES (?, ?, 1, datetime('now'))")->execute([$type, $entry]);

            $scan = $this->scan(['targets' => [$this->site . '/elsewhere'], 'keywords' => ['item']]);
            $this->assertTrue(str_contains((string) $this->app->scan()->getScanResults((int) $scan['id'])[0]['error_message'], 'POLICY_BLOCK'));
            $this->resetCircuit();
            foreach (['localhost', 'LOCALHOST.', 'sub.localhost'] as $host) {
                $scan = $this->scan(['targets' => [str_replace('localhost', $host, $forbidden)], 'keywords' => ['item']]);
                $this->assertSame('cancelled', $scan['status'], $type . ' list: ' . $host);
            }
            $this->assertSame([], $this->app->sitemapDiscovery()->discover($forbidden)['urls']);
            $this->assertSame([], $this->app->sitemapDiscovery()->discover($this->site . '/sitemaps-elsewhere')['urls']);

            $this->assertSame(false, $visited(), $type . ' list: the forbidden site must not be requested.');
            $this->assertSame('completed', $this->scan(['keywords' => ['item']])['status'], 'Other sites stay available.');
            $visited();
            $pdo->exec('DELETE FROM domain_policies');
        }
        unlink($this->tmpDir() . '/elsewhere');

        $policy = static function (array $rows) use ($pdo): DomainPolicy {
            $pdo->exec('DELETE FROM domain_policies');
            foreach ($rows as [$type, $domain]) {
                $pdo->prepare("INSERT INTO domain_policies (list_type, domain, created_by, created_at) VALUES (?, ?, 1, datetime('now'))")->execute([$type, $domain]);
            }
            return new DomainPolicy($pdo);
        };
        $deny = $policy([['deny', 'https://Müller.example/'], ['deny', '127.0.0.1']]);
        foreach (['xn--mller-kva.example', 'a.müller.example', '2130706433'] as $host) {
            $this->assertSame(false, $deny->isAllowed($host), $host);
        }
        $this->assertTrue($deny->isAllowed('notxn--mller-kva.example'));
        $allow = $policy([['allow', 'example.com'], ['allow', '*.broken']]);
        $this->assertSame([true, true, false, false], array_map($allow->isAllowed(...), ['example.com', 'www.example.com', 'evil.example.com', 'example.org']));
        $this->assertSame(false, $policy([['allow', '*.broken']])->isAllowed('example.com'), 'A broken entry must not open the list.');
        $pdo->exec('DELETE FROM domain_policies');
    }

    private function testSitemapRedirect(): void
    {
        $result = $this->app->sitemapDiscovery()->discover($this->site);
        $this->assertSame([], $result['errors']);
        $this->assertSame(['https://example.com/a', 'https://example.com/b'], $result['urls']);
    }

    private function testWebhook(): void
    {
        $this->app->pdo()->prepare('INSERT INTO webhooks (url) VALUES (?)')->execute([$this->site . '/webhook']);
        $scan = $this->scan(['keywords' => ['bahis']]);

        $payload = json_decode((string) file_get_contents($this->webhookLog), true);
        $this->assertSame('scan.completed', $payload['event']);
        $this->assertSame((int) $scan['id'], $payload['scanJobId']);
        $this->assertSame('completed', $payload['payload']['status']);
        $this->assertSame('sent', $this->app->pdo()->query('SELECT status FROM notifications ORDER BY id DESC')->fetchAll(\PDO::FETCH_COLUMN)[0]);
    }

    private function testPrivateNetworkIsBlocked(): void
    {
        $app = $this->createApp(false);
        $job = $app->scan()->createScanJob(1, ['targets' => [$this->site], 'keywords' => ['bahis'], 'sync' => true]);
        $this->assertSame('failed', $app->scan()->processScanJob((int) $job['id'])['status']);
        $this->assertTrue(str_contains((string) $app->scan()->getScanResults((int) $job['id'])[0]['error_message'], 'SSRF_BLOCK'));
        $this->assertSame(0, count($app->sitemapDiscovery()->discover($this->site)['urls']));
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function scan(array $payload): array
    {
        $job = $this->app->scan()->createScanJob(1, $payload + ['targets' => [$this->site], 'sync' => true]);

        return $this->app->scan()->processScanJob((int) $job['id']);
    }

    private function resetCircuit(): void
    {
        $this->app->pdo()->exec('DELETE FROM domain_circuit');
    }

    private function createApp(bool $allowPrivateNetwork): App
    {
        $root = $this->tmpDir() . '/pipeline-' . ($allowPrivateNetwork ? 'open' : 'closed');
        mkdir($root);

        return new App(array_replace(Config::load($root), ['allow_private_network' => $allowPrivateNetwork, 'max_retries' => 0]));
    }

    private function assertThrows(callable $callback, ?string $message = null): void
    {
        try {
            $callback();
        } catch (\RuntimeException $e) {
            $this->assertSame($message ?? $e->getMessage(), $e->getMessage());
            return;
        }

        $this->assertTrue(false, 'Expected an exception.');
    }

    private function fixtureSite(): string
    {
        $dir = var_export($this->tmpDir(), true);
        $webhookLog = var_export($this->webhookLog, true);

        return <<<PHP
        <?php
        \$path = parse_url(\$_SERVER['REQUEST_URI'], PHP_URL_PATH);
        file_put_contents($dir . '/hosts', \$_SERVER['HTTP_HOST'] . "\n", FILE_APPEND);
        \$elsewhere = is_file($dir . '/elsewhere') ? file_get_contents($dir . '/elsewhere') : '';
        if (\$elsewhere !== '' && \$path === '/elsewhere') { header('Location: ' . \$elsewhere . '/', true, 302); return; }
        if (\$elsewhere !== '' && \$path === '/' && (\$_GET['s'] ?? '') === 'paged') { echo '<a rel="next" href="' . \$elsewhere . '/">paged?</a>'; return; }
        if (\$elsewhere !== '' && \$path === '/sitemap.xml') {
            echo '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>' . \$elsewhere . '/wp-sitemap.xml</loc></sitemap></sitemapindex>';
            return;
        }
        if (is_file($dir . '/blocked')) { http_response_code(403); echo 'Forbidden'; return; }
        if (\$path === '/webhook') { file_put_contents($webhookLog, file_get_contents('php://input')); return; }
        if (\$path === '/sitemap.xml') { header('Location: /wp-sitemap.xml', true, 302); return; }
        if (\$path === '/wp-sitemap.xml') {
            header('Content-Type: application/xml');
            echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url></urlset>';
            return;
        }
        if (\$path === '/bomb') {
            header('Content-Encoding: gzip');
            \$zip = deflate_init(ZLIB_ENCODING_GZIP);
            for (\$i = 0; \$i < 160; \$i++) { echo deflate_add(\$zip, str_repeat('a', 1048576), ZLIB_NO_FLUSH); }
            echo deflate_add(\$zip, '', ZLIB_FINISH);
            return;
        }
        if (\$path === '/deep/page/') { echo '<a href="offer">Hidden offer</a>'; return; }
        if (str_starts_with(\$path, '/cancel/')) {
            \$pdo = new PDO('sqlite:' . $dir . '/pipeline-open/storage/checker.sqlite');
            \$pdo->exec("UPDATE scan_jobs SET status = 'cancelled' WHERE id = " . (int) file_get_contents($dir . '/cancel-id'));
            echo '<a href="/i">item</a>';
            return;
        }
        if (\$path !== '/') { http_response_code(404); echo 'Not found'; return; }
        echo '<meta charset="utf-8"><a href="/1">BAHİS Siteleri</a><a href="/2">КАЗИНО</a><a href="/3">ÇEVRİM Şartı</a>'
            . "<a href='/4'>Online\n   Casino</a><a href='mailto:x@y.example'>mailme</a>";
        for (\$i = 0; \$i < 12; \$i++) { echo "<a href='/item/\$i'>Item \$i</a>"; }
        PHP;
    }
}
