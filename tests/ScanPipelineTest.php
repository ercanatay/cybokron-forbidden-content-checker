<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\App;
use ForbiddenChecker\Config;
use ForbiddenChecker\Domain\Scan\DomainPolicy;
use ForbiddenChecker\Domain\Scan\LimitExceededException;
use ForbiddenChecker\Domain\Scan\SuppressionService;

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

        $this->testSecretsAreEncryptedAtStart();
        $this->testKeywordMatching();
        $this->testOptionsAndProfiles();
        $this->testPageTargets();
        $this->testBlockedSiteIsNotReportedClean();
        $this->testInvalidRegexIsRejected();
        $this->testRegexLimitIsNoCleanResult();
        $this->testSuppressedMatchesAreKept();
        $this->testSuppressedIsNotResolved();
        $this->testUnreadTargetIsNotResolved();
        $this->testCancellationAndRecovery();
        $this->testOversizedAnswerEndsTheJob();
        $this->testJobIsGivenUpAfterRepeatedInterruptions();
        $this->testSyncJobsAreNotQueued();
        $this->testSchedules();
        $this->testCircuitBreakerUsesUtc();
        $this->testDomainPolicyCoversEveryRequest();
        $this->testSitemapRedirect();
        $this->testSitemapRequestsAreLimited();
        $this->testScanLimits();
        $this->testWebhook();
        $this->testPrivateNetworkIsBlocked();
        $this->testOnlyAllowedPortsAreRequested();
    }

    private function testSecretsAreEncryptedAtStart(): void
    {
        $this->app->pdo()->exec("UPDATE users SET mfa_secret = 'JBSWY3DPEHPK3PXP' WHERE id = 1");
        $this->app->pdo()->exec("INSERT INTO webhooks (url, secret) VALUES ('https://hooks.example/', 'secret-of-this-receiver')");
        new App($this->app->config());
        $this->assertTrue(str_starts_with((string) $this->app->pdo()->query('SELECT mfa_secret FROM users WHERE id = 1')->fetchAll(\PDO::FETCH_COLUMN)[0], 'enc:v1:'));
        $this->assertTrue(str_starts_with((string) $this->app->pdo()->query('SELECT secret FROM webhooks')->fetchAll(\PDO::FETCH_COLUMN)[0], 'enc:v1:'));
        $this->app->pdo()->exec('UPDATE users SET mfa_secret = NULL; DELETE FROM webhooks');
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

    private function testRegexLimitIsNoCleanResult(): void
    {
        file_put_contents($this->tmpDir() . '/long-title', '1');
        $regex = ['keywords' => ['(a+)+b|casino'], 'keywordMode' => 'regex'];
        $scan = $this->scan($regex);
        $rows = $this->app->scan()->getScanResults((int) $scan['id']);
        $this->assertSame(['partial', 'regex_runtime_error'], [$scan['status'], $rows[0]['error_code']], 'A text that could not be checked is not clean.');

        // A rule that cannot be checked must not hide anything, and is reported.
        $this->app->pdo()->exec("INSERT INTO suppression_rules (id, name, pattern, is_active, created_by, created_at) VALUES (1, 'complex', '(a+)+b|zzz', 1, 1, '')");
        $scan = $this->scan(['keywords' => ['casino']]);
        $this->assertSame([1, 0], [(int) $scan['match_count'], (int) $scan['suppressed_count']]);
        $this->assertTrue(str_contains((string) file_get_contents($this->app->config()['log_file']), 'A suppression rule could not be checked.'));
        $this->app->pdo()->exec('DELETE FROM suppression_rules');
        unlink($this->tmpDir() . '/long-title');
    }

    private function testSuppressedMatchesAreKept(): void
    {
        $this->app->pdo()->exec("INSERT INTO suppression_rules (id, name, pattern, scope_domain, is_active, created_by, created_at) VALUES
            (1, 'item 1', 'item 1\$', 'http://127.0.0.1/', 1, 1, ''), (2, 'other site', 'item', 'other.example', 1, 1, '')");
        $scan = $this->scan(['keywords' => ['item']]);
        $this->assertSame([4, 1], [(int) $scan['match_count'], (int) $scan['suppressed_count']], 'The summary must tell how many matches were hidden.');

        $visible = $this->app->scan()->getScanResults((int) $scan['id']);
        $this->assertSame([4, 1], [count($visible), (int) $visible[0]['suppressed_matches']]);
        $this->assertSame([1], array_values(array_filter(array_column($this->app->scan()->getScanResults((int) $scan['id'], true), 'is_suppressed'))), 'The hidden match itself must be stored.');
        $this->app->pdo()->exec('DELETE FROM suppression_rules');

        foreach (['.', '.*', 'a*', '\w', 'https?://', '^http', '/', 'e|\d'] as $pattern) {
            $this->assertTrue(SuppressionService::isTooBroad($pattern), $pattern);
        }
        foreach (['casino', 'example\.com', '^Casino Royale', '/blog/\d+'] as $pattern) {
            $this->assertSame(false, SuppressionService::isTooBroad($pattern), $pattern);
        }
    }

    private function testSuppressedIsNotResolved(): void
    {
        $scans = $this->app->scan();
        $pdo = $this->app->pdo();
        $diff = static function (array $scan, array $baseline) use ($scans): array {
            $diff = $scans->diffAgainstBaseline((int) $scan['id'], (int) $baseline['id']);
            return [
                'new' => array_column($diff['new'], 'was_suppressed', 'title'),
                'resolved' => array_column($diff['resolved'], 'title'),
                'suppressed' => array_column($diff['suppressed'], 'title'),
                'unchanged' => $diff['unchanged_count'],
            ];
        };

        $all = $this->scan(['keywords' => ['item', 'bahis']]);
        $pdo->exec("INSERT INTO suppression_rules (id, name, pattern, is_active, created_by, created_at) VALUES (1, 'item 1', 'item 1\$', 1, 1, '')");
        $hidden = $this->scan(['keywords' => ['item', 'bahis']]);
        $this->assertSame(['new' => [], 'resolved' => [], 'suppressed' => ['Item 1'], 'unchanged' => 5], $diff($hidden, $all), 'A hidden finding is still on the site.');
        $this->assertSame(['new' => ['Item 1' => true], 'resolved' => [], 'suppressed' => [], 'unchanged' => 5], $diff($all, $hidden), 'Without the rule it is reported again.');
        $this->assertSame(['new' => [], 'resolved' => [], 'suppressed' => [], 'unchanged' => 5], $diff($hidden, $hidden));

        // Really gone or really new, with the rule in place.
        $less = $this->scan(['keywords' => ['item']]);
        $this->assertSame(['new' => [], 'resolved' => ['BAHİS Siteleri'], 'suppressed' => ['Item 1'], 'unchanged' => 4], $diff($less, $all));
        $this->assertSame(['new' => ['BAHİS Siteleri' => false], 'resolved' => [], 'suppressed' => [], 'unchanged' => 4], $diff($hidden, $less));

        $trend = $scans->trend('day');
        $sums = $pdo->query('SELECT SUM(match_count), SUM(suppressed_count) FROM scan_jobs')->fetchAll(\PDO::FETCH_NUM)[0];
        $this->assertSame(array_map('intval', $sums), [(int) array_sum(array_column($trend, 'match_count')), (int) array_sum(array_column($trend, 'suppressed_count'))]);
        $this->assertTrue((int) $sums[1] >= 3);
        $dashboard = $this->app->dashboard()->getSummary();
        $this->assertSame([(int) $sums[1], (int) $sums[1]], [$dashboard['overview']['total_suppressed'], (int) array_sum(array_column($dashboard['daily_activity'], 'total_suppressed'))]);
        $pdo->exec('DELETE FROM suppression_rules');
    }

    /** Findings of a site that did not answer are not gone; nobody knows. */
    private function testUnreadTargetIsNotResolved(): void
    {
        $scans = $this->app->scan();
        $pdo = $this->app->pdo();
        $diff = static function (array $scan, array $baseline) use ($scans): array {
            $diff = $scans->diffAgainstBaseline((int) $scan['id'], (int) $baseline['id']);
            return [
                'new' => array_column($diff['new'], 'title'),
                'resolved' => array_column($diff['resolved'], 'title'),
                'unverified' => array_map(static fn (array $match): array => [$match['title'], $match['target'], $match['target_status'], $match['error_code']], $diff['unverified']),
                'unchanged' => $diff['unchanged_count'],
            ];
        };
        $unverified = static fn (string $target, string $status, ?string $code): array => ['new' => [], 'resolved' => [], 'unverified' => [['BAHİS Siteleri', $target, $status, $code]], 'unchanged' => 0];
        $trend = static fn (): int => (int) array_sum(array_column($scans->trend('day'), 'unverified_target_count'));

        $before = $this->scan(['keywords' => ['bahis']]);
        $counted = $trend();
        file_put_contents($this->tmpDir() . '/blocked', '1');
        $failed = $this->scan(['targets' => [$this->site . '/'], 'keywords' => ['bahis']]);
        unlink($this->tmpDir() . '/blocked');
        $this->assertSame('failed', $failed['status']);
        $this->assertSame($unverified($this->site, 'failed', 'fetch_failed'), $diff($failed, $before), 'A site that could not be read has resolved nothing.');
        $this->assertSame($counted + 1, $trend());

        $pdo->exec("INSERT OR REPLACE INTO domain_circuit (domain, failure_count, open_until) VALUES ('127.0.0.1', 3, datetime('now', '+5 minutes'))");
        $this->assertSame($unverified($this->site, 'cancelled', 'circuit_open'), $diff($this->scan(['keywords' => ['bahis']]), $before));
        $this->resetCircuit();

        $this->assertSame($unverified($this->site, 'not_scanned', null), $diff($this->scan(['targets' => [str_replace('127.0.0.1', 'localhost', $this->site)], 'keywords' => ['zzz']]), $before), 'Another target says nothing about this one.');
        $waiting = $scans->createScanJob(1, ['targets' => [$this->site], 'keywords' => ['bahis']]);
        $this->assertSame($unverified($this->site, 'not_scanned', null), $diff($waiting, $before), 'A scan that has not run has checked nothing.');
        $pdo->exec('DELETE FROM scan_jobs WHERE id = ' . (int) $waiting['id']);

        // Read completely: gone. Read in part: unknown.
        $without = $this->scan(['keywords' => ['zzz']]);
        $this->assertSame(['new' => [], 'resolved' => ['BAHİS Siteleri'], 'unverified' => [], 'unchanged' => 0], $diff($without, $before));
        $pdo->exec("UPDATE scan_results SET status = 'partial', error_code = 'fetch_failed' WHERE scan_job_id = " . (int) $without['id']);
        $this->assertSame($unverified($this->site, 'partial', 'fetch_failed'), $diff($without, $before));

        // Found through two targets, of which only one was read again.
        $second = $this->site . '/?second=1';
        $both = $this->scan(['targets' => [$second, $this->site], 'keywords' => ['bahis']]);
        $this->assertSame($unverified($second, 'not_scanned', null), $diff($this->scan(['keywords' => ['zzz']]), $both));
        $this->assertSame(['new' => [], 'resolved' => [], 'unverified' => [], 'unchanged' => 1], $diff($before, $both), 'It is still there.');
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
                ['FCC_DB_PATH' => $this->tmpDir() . '/pipeline-open/storage/checker.sqlite', 'FCC_LOG_FILE' => $this->tmpDir() . '/bomb.log', 'FCC_ALLOW_PRIVATE_NETWORK' => '1', 'FCC_ALLOWED_PORTS' => '*', 'FCC_MAX_RETRIES' => '0'] + getenv()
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

        $pdo->exec("INSERT INTO domain_policies (list_type, domain, created_by, created_at) VALUES ('deny', '127.0.0.1', 1, '')");
        $scan = $this->scan(['targets' => [str_replace('127.0.0.1', '[::ffff:127.0.0.1]', $this->site)], 'keywords' => ['item']]);
        $this->assertSame(['cancelled', false], [$scan['status'], is_file($this->tmpDir() . '/hosts')], 'An IPv6 spelling must not get around the list.');
        $pdo->exec('DELETE FROM domain_policies');
        $this->assertSame('completed', $this->scan(['keywords' => ['item']])['status']);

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
        // Another spelling of a denied address is the same address, and IPv6 entries work as stored.
        $deny = $policy([['deny', '8.8.8.8'], ['deny', '2001:db8::1'], ['deny', '::ffff:9.9.9.9']]);
        foreach (['[::ffff:8.8.8.8]', '::ffff:808:808', '[64:ff9b::808:808]', '[2001:DB8:0::1]', '2001:db8::1', '9.9.9.9'] as $host) {
            $this->assertSame(false, $deny->isAllowed($host), $host);
        }
        $this->assertTrue($deny->isAllowed('2001:db8::2') && $deny->isAllowed('[::ffff:1.1.1.1]'));
        $allow = $policy([['allow', 'https://[::ffff:8.8.8.8]/'], ['allow', '2001:db8::1']]);
        $this->assertSame([true, true, true, false], array_map($allow->isAllowed(...), ['8.8.8.8', '[::ffff:808:808]', '[2001:db8::1]', '2001:db8::2']));
        $this->assertSame('8.8.8.8', DomainPolicy::hostOf('[::ffff:8.8.8.8]'), 'New entries are stored as IPv4.');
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

    private function testSitemapRequestsAreLimited(): void
    {
        $log = $this->tmpDir() . '/hosts';
        file_put_contents($this->tmpDir() . '/sitemap-index', '1');

        @unlink($log);
        $result = $this->app->sitemapDiscovery()->discover($this->site);
        $this->assertSame(50, count(file($log) ?: []), 'An index with 1000 entries must not cause 1000 requests.');
        $this->assertTrue(count($result['errors']) <= 52);
        $this->assertTrue(str_contains(implode(' ', $result['errors']), 'the limit of 50 requests'));
        $this->assertTrue(!str_contains((string) file_get_contents($log), 'localhost'), 'Sitemaps of other sites are not read.');
        $this->assertTrue(in_array('Sitemaps on other sites were skipped.', $result['errors'], true));

        unlink($this->tmpDir() . '/sitemap-index');
        $this->assertTrue(DomainPolicy::isSameSite('maps.example.com', 'www.example.com', true) && !DomainPolicy::isSameSite('notexample.com', 'example.com', true));
    }

    private function testScanLimits(): void
    {
        $scans = $this->app->scan();
        $targets = static fn (int $count): array => array_map(static fn (int $i): string => "t$i.example", range(1, $count));
        $keywords = static fn (int $count): array => array_map(static fn (int $i): string => "k$i", range(1, $count));
        $limit = function (callable $callback): ?string {
            try {
                $callback();
            } catch (LimitExceededException $e) {
                return $e->field;
            }
            return null;
        };
        $create = fn (array $payload, bool $interactive = false): ?string => $limit(fn () => $scans->createScanJob(1, $payload + ['sync' => true], $interactive));

        $jobs = (int) $this->app->pdo()->query('SELECT COUNT(*) FROM scan_jobs')->fetchColumn();
        $this->assertSame('targets', $create(['targets' => $targets(1001), 'keywords' => ['x']]));
        $this->assertSame('keywords', $create(['targets' => ['a.example'], 'keywords' => $keywords(101)]));
        $this->assertSame('checks', $create(['targets' => $targets(1000), 'keywords' => $keywords(11)]));
        $this->assertSame('syncChecks', $create(['targets' => $targets(51), 'keywords' => ['x']], true));
        $this->assertSame('targetLength', $create(['targets' => ['a.example/' . str_repeat('x', 3000)], 'keywords' => ['x']]));
        $this->assertSame('keywordLength', $create(['targets' => ['a.example'], 'keywords' => [str_repeat('x', 501)]]));
        $this->assertSame('targets', $limit(fn () => $this->app->schedules()->createSchedule(1, ['name' => 'n', 'targets' => $targets(1001), 'keywords' => ['x'], 'cron' => 'daily'])));
        $this->assertSame($jobs, (int) $this->app->pdo()->query('SELECT COUNT(*) FROM scan_jobs')->fetchColumn(), 'A refused scan leaves no job.');
        $this->assertSame(null, $create(['targets' => $targets(1000), 'keywords' => $keywords(10)]), 'The limits themselves are allowed.');

        $queue = fn (): ?string => $limit(fn () => $scans->createScanJob(1, ['targets' => ['a.example'], 'keywords' => ['x']]));
        for ($i = 0; $i < 100; $i++) {
            $this->assertSame(null, $queue());
        }
        $this->assertSame('queuedScans', $queue());
        $this->app->pdo()->exec("DELETE FROM scan_jobs WHERE status IN ('queued', 'pending')");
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

    private function testOnlyAllowedPortsAreRequested(): void
    {
        $port = (int) parse_url($this->site, PHP_URL_PORT);
        $elsewhere = $this->startServer($this->tmpDir() . '/site.php', $this->tmpDir());
        $app = $this->createApp(true, 'ports', ['allowed_ports' => [$port]]);
        $scan = static function (string $target) use ($app): array {
            $job = $app->scan()->createScanJob(1, ['targets' => [$target], 'keywords' => ['item'], 'sync' => true]);
            $job = $app->scan()->processScanJob((int) $job['id']);
            return [$job['status'], (string) $app->scan()->getScanResults((int) $job['id'])[0]['error_message']];
        };
        $visited = function () use ($elsewhere): bool {
            $hosts = is_file($this->tmpDir() . '/hosts') ? (string) file_get_contents($this->tmpDir() . '/hosts') : '';
            @unlink($this->tmpDir() . '/hosts');
            return str_contains($hosts, substr($elsewhere, 7));
        };
        $visited();

        $this->assertSame('completed', $scan($this->site)[0]);
        [$status, $error] = $scan($elsewhere);
        $this->assertTrue($status === 'failed' && str_contains($error, 'SSRF_BLOCK: Port ' . parse_url($elsewhere, PHP_URL_PORT) . ' is not allowed'), $error);
        $this->assertSame([], $app->sitemapDiscovery()->discover($elsewhere)['urls']);

        // Neither a redirect nor a sitemap index opens another port.
        file_put_contents($this->tmpDir() . '/elsewhere', $elsewhere);
        $this->assertTrue(str_contains($scan($this->site . '/elsewhere')[1], 'SSRF_BLOCK_REDIRECT: Port '));
        $app->sitemapDiscovery()->discover($this->site);
        unlink($this->tmpDir() . '/elsewhere');
        $this->assertSame(false, $visited(), 'Nothing may be sent to another port.');

        // An installation without the setting uses the web ports only.
        $this->assertTrue(str_contains($this->createApp(true, 'default-ports', [])->sitemapDiscovery()->discover($this->site)['errors'][0] ?? '', 'Failed to fetch'));
        $this->assertSame(false, is_file($this->tmpDir() . '/hosts'));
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

    /** @param array<string, mixed> $config The fixture site has a random port, so every port is open by default */
    private function createApp(bool $allowPrivateNetwork, ?string $name = null, array $config = ['allowed_ports' => null]): App
    {
        $root = $this->tmpDir() . '/pipeline-' . ($name ?? ($allowPrivateNetwork ? 'open' : 'closed'));
        mkdir($root);

        return new App(array_replace(Config::load($root), ['allow_private_network' => $allowPrivateNetwork, 'max_retries' => 0], $config));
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
        if (is_file($dir . '/sitemap-index')) {
            if (\$path !== '/sitemap.xml') { http_response_code(404); return; }
            echo '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>http://localhost:' . \$_SERVER['SERVER_PORT'] . '/x.xml</loc></sitemap>';
            for (\$i = 0; \$i < 1000; \$i++) { echo '<sitemap><loc>http://' . \$_SERVER['HTTP_HOST'] . '/child-' . \$i . '.xml</loc></sitemap>'; }
            echo '</sitemapindex>';
            return;
        }
        if (is_file($dir . '/long-title') && \$path === '/') { echo '<a href="/x">' . str_repeat('a', 5000) . ' casino</a>'; return; }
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
