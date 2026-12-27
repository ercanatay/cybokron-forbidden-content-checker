<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Config;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Update\UpdateStateRepository;
use PDO;

/**
 * What answers give away, their security headers, and the switch of the legacy endpoint.
 */
final class WebHardeningTest extends TestCase
{
    private string $public;
    private string $base;
    /** @var array<string, string> */
    private array $env;
    private PDO $pdo;

    public function run(): void
    {
        $this->public = dirname(__DIR__) . '/public';
        $this->env = [
            'FCC_DB_PATH' => $this->tmpDir() . '/web-hardening.sqlite',
            'FCC_LOG_FILE' => $this->tmpDir() . '/web-hardening.log',
            'FCC_RATE_LIMIT_USER' => '1000',
            'FCC_RATE_LIMIT_GLOBAL' => '1000',
        ];
        $this->base = $this->startServer($this->public . '/index.php', $this->public, $this->env);
        $session = $this->login($this->base);
        $this->pdo = (new Database($this->env['FCC_DB_PATH']))->pdo();

        $this->testSecurityHeaders();
        $this->testPageWithoutJavaScript();
        $this->testUnexpectedTypesAreRefused($session);
        $this->testMonitoring($session);
        $this->testUpdaterDetailsAreForAdministrators($session);
        $this->testDebugModeStaysOutOfProduction();
        $this->testLegacyEndpoint($session);
    }

    private function testSecurityHeaders(): void
    {
        $page = $this->http($this->base, 'GET', '/');
        preg_match("/script-src 'self' 'nonce-([^']+)'/", $page['headers']['content-security-policy'] ?? '', $match);
        $this->assertTrue(isset($match[1]) && strlen($match[1]) >= 22, 'The page needs a policy with a nonce.');
        $this->assertSame(1, substr_count($page['body'], '<script nonce="' . $match[1] . '">'));
        $this->assertSame(0, preg_match('/<script>|<style|\sstyle=|\son\w+=/', explode('window.__FCC_STATE__', $page['body'])[0]), 'The policy forbids other inline code.');
        $this->assertTrue(!str_contains($this->http($this->base, 'GET', '/')['headers']['content-security-policy'], $match[1]), 'Every page has its own nonce.');

        foreach (['/', '/api/v1/healthz', '/api/v1/me', '/no-such-page'] as $path) {
            $headers = $this->http($this->base, 'GET', $path)['headers'];
            $this->assertSame(['nosniff', 'DENY', 'same-origin'], [$headers['x-content-type-options'] ?? '', $headers['x-frame-options'] ?? '', $headers['referrer-policy'] ?? ''], $path);
            $this->assertTrue(str_contains($headers['content-security-policy'] ?? '', "frame-ancestors 'none'") && isset($headers['permissions-policy']), $path);
            $this->assertTrue(!isset($headers['x-powered-by']) && !isset($headers['strict-transport-security']), $path);
        }

        $hsts = $this->startServer($this->public . '/index.php', $this->public, ['FCC_HSTS_MAX_AGE' => '600'] + $this->env);
        $this->assertTrue(!isset($this->http($hsts, 'GET', '/')['headers']['strict-transport-security']), 'Only over HTTPS.');
        $this->assertSame('max-age=600', $this->http($hsts, 'GET', '/', null, ['X-Forwarded-Proto: https'])['headers']['strict-transport-security'] ?? '');
    }

    private function testPageWithoutJavaScript(): void
    {
        $seen = [];
        foreach (glob(dirname(__DIR__) . '/locales/*.json') ?: [] as $file) {
            $locale = basename($file, '.json');
            $text = json_decode((string) file_get_contents($file), true)['app.no_script'];
            $body = $this->http($this->base, 'GET', '/?lang=' . $locale)['body'];
            $this->assertSame(1, preg_match('~<div class="app" id="app" lang="' . $locale . '" dir="(ltr|rtl)"><noscript>(.*?)</noscript></div>~s', $body, $match), $locale);
            $this->assertSame($locale === 'ar-SA' ? 'rtl' : 'ltr', $match[1]);
            $this->assertTrue(str_contains($text, 'JavaScript') && str_contains($match[2], '<p>' . htmlspecialchars($text, ENT_QUOTES, 'UTF-8') . '</p>'), $locale . ': ' . $match[2]);
            $this->assertSame(0, preg_match('/<script|<style|\sstyle=|\son\w+=/', $match[2]), 'The policy forbids inline code.');
            $seen[] = $text;
        }
        $this->assertSame(10, count(array_unique($seen)), 'Every language has its own text.');
    }

    /** @param array<int, string> $session */
    private function testUnexpectedTypesAreRefused(array $session): void
    {
        $odd = ['x' => ['y']];
        foreach ([
            '/auth/tokens' => ['name' => $odd, 'scope' => $odd],
            '/scans' => ['targets' => [$odd, [1]], 'keywords' => [$odd]],
            '/domain-policies' => ['listType' => $odd, 'domain' => $odd],
            '/suppression-rules' => ['name' => $odd, 'pattern' => $odd, 'scopeDomain' => $odd],
            '/scan-profiles' => ['name' => $odd, 'keywords' => ['x']],
            '/keyword-sets' => ['name' => $odd, 'terms' => ['x']],
            '/sitemap/discover' => ['domain' => $odd],
            '/bulk-import' => ['content' => $odd, 'format' => $odd],
            '/tags' => ['name' => $odd, 'color' => $odd],
            '/schedules' => ['name' => $odd, 'cron' => $odd, 'targets' => [$odd], 'keywords' => [$odd]],
            '/updates/approve' => ['version' => $odd],
        ] as $path => $body) {
            $answer = $this->http($this->base, 'POST', '/api/v1' . $path, $body, $session);
            $this->assertSame(422, $answer['status'], $path . ': ' . substr($answer['body'], 0, 200));
            $this->assertTrue(is_array($answer['json']) && !str_contains($answer['body'], dirname(__DIR__)), $path . ' must answer with plain JSON.');
        }
    }

    /** @param array<int, string> $session */
    private function testMonitoring(array $session): void
    {
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/metrics')['status'], 'Numbers of scans are not public.');
        $metrics = $this->http($this->base, 'GET', '/api/v1/metrics', null, $session);
        $this->assertTrue($metrics['status'] === 200 && str_contains($metrics['body'], 'fcc_scan_jobs_total'));

        $token = $this->http($this->base, 'POST', '/api/v1/auth/tokens', ['name' => 'prometheus', 'scope' => 'metrics:read'], $session)['json']['data']['token'];
        $scrape = $this->http($this->base, 'GET', '/api/v1/metrics', null, ['Authorization: Bearer ' . $token]);
        $this->assertTrue($scrape['status'] === 200 && str_starts_with($scrape['headers']['content-type'], 'text/plain'));

        $ready = $this->http($this->base, 'GET', '/api/v1/readyz');
        $this->assertSame([200, ['ready', 'timestamp']], [$ready['status'], array_keys($ready['json']['data'])]);
    }

    /** @param array<int, string> $session */
    private function testUpdaterDetailsAreForAdministrators(array $session): void
    {
        (new UpdateStateRepository($this->pdo))->patchState(['lastError' => 'fatal: /srv/secret/path', 'rollbackMeta' => ['dbBackupPath' => '/srv/secret/db'], 'approvedBy' => 1]);
        $status = fn (array $headers): array => $this->http($this->base, 'GET', '/api/v1/updates/status', null, $headers);

        $this->assertTrue(str_contains($status($session)['body'], '/srv/secret/path'), 'Administrators need the reason.');
        foreach (['scan:read' => false, 'scan:read admin:write' => true] as $scope => $expected) {
            $token = $this->http($this->base, 'POST', '/api/v1/auth/tokens', ['scope' => $scope], $session)['json']['data']['token'];
            $this->assertSame($expected, str_contains($status(['Authorization: Bearer ' . $token])['body'], '/srv/secret'), $scope);
        }

        $this->pdo->exec("UPDATE user_roles SET role_id = (SELECT id FROM roles WHERE name = 'viewer')");
        $answer = $status($session);
        $this->pdo->exec("UPDATE user_roles SET role_id = (SELECT id FROM roles WHERE name = 'admin')");
        $this->assertTrue($answer['status'] === 200 && isset($answer['json']['data']['update']['installedVersion']));
        $this->assertTrue(!str_contains($answer['body'], '/srv/secret') && !array_key_exists('approvedBy', $answer['json']['data']['update']));
    }

    private function testDebugModeStaysOutOfProduction(): void
    {
        $debug = function (string $environment): bool {
            putenv('FCC_APP_DEBUG=1');
            putenv('FCC_APP_ENV=' . $environment);
            try {
                return Config::load($this->tmpDir() . '/web-hardening-root')['app_debug'];
            } finally {
                putenv('FCC_APP_DEBUG');
                putenv('FCC_APP_ENV');
            }
        };
        $this->assertSame([false, true], [$debug('production'), $debug('development')]);
    }

    /** @param array<int, string> $session */
    private function testLegacyEndpoint(array $session): void
    {
        $script = $this->public . '/forbidden_checker.php';
        $ajax = 'X-Requested-With: XMLHttpRequest';

        $on = $this->startServer($script, $this->public, $this->env);
        $this->assertSame(419, $this->http($on, 'POST', '/', ['domain' => ''], [$session[1], $ajax])['status'], 'The legacy endpoint needs the CSRF token.');
        $this->assertSame(400, $this->http($on, 'POST', '/', ['domain' => ['x']], [...$session, $ajax])['status']);
        $redirect = $this->http($on, 'GET', '/');
        $this->assertSame([302, 'DENY'], [$redirect['status'], $redirect['headers']['x-frame-options'] ?? '']);
        $this->assertTrue(str_contains($this->http($this->base, 'GET', '/')['body'], '"legacyEnabled":true'));

        $limited = $this->startServer($script, $this->public, ['FCC_RATE_LIMIT_USER' => '3'] + $this->env);
        $this->pdo->exec('DELETE FROM rate_limits');
        $statuses = [];
        for ($i = 0; $i < 5; $i++) {
            $statuses[] = $this->http($limited, 'POST', '/', ['domain' => ''], [...$session, $ajax])['status'];
        }
        $this->assertSame([400, 400, 400, 429, 429], $statuses);
        $this->pdo->exec('DELETE FROM rate_limits');

        $jobs = (int) $this->pdo->query('SELECT COUNT(*) FROM scan_jobs')->fetchColumn();
        $off = $this->startServer($script, $this->public, ['FCC_COMPAT_LEGACY_ENABLED' => '0'] + $this->env);
        $this->assertSame(410, $this->http($off, 'POST', '/', ['domain' => 'a.example'], [...$session, $ajax])['status'], 'The switch must turn the endpoint off.');
        $this->assertSame($jobs, (int) $this->pdo->query('SELECT COUNT(*) FROM scan_jobs')->fetchColumn());
        $offUi = $this->startServer($this->public . '/index.php', $this->public, ['FCC_COMPAT_LEGACY_ENABLED' => '0'] + $this->env);
        $this->assertTrue(str_contains($this->http($offUi, 'GET', '/')['body'], '"legacyEnabled":false'));
    }

    /** @return array{0: string, 1: string} */
    private function login(string $base): array
    {
        $login = $this->http($base, 'POST', '/api/v1/auth/login', ['email' => 'admin@example.com', 'password' => (string) getenv('FCC_ADMIN_PASSWORD')]);

        return ['X-CSRF-Token: ' . $login['json']['data']['csrfToken'], 'Cookie: ' . $login['cookie']];
    }
}
