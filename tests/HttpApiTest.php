<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Scan\TagService;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Security\ReportSigner;

/**
 * Exercises the front controller over HTTP with a temporary database.
 */
final class HttpApiTest extends TestCase
{
    private string $base;

    public function run(): void
    {
        $dbPath = $this->tmpDir() . '/http.sqlite';
        $public = dirname(__DIR__) . '/public';
        $this->base = $this->startServer($public . '/index.php', $public, [
            'FCC_DB_PATH' => $dbPath,
            'FCC_LOG_FILE' => $this->tmpDir() . '/http.log',
            'FCC_APP_SECRET' => 'http-test',
            'FCC_APP_DEBUG' => '0',
            'FCC_DEFAULT_LOCALE' => 'tr-TR',
            'FCC_ADMIN_EMAIL' => 'admin@example.com',
            'FCC_ADMIN_PASSWORD' => 'Http-Test-1!',
            'FCC_ALLOW_PRIVATE_NETWORK' => '0',
            'FCC_RATE_LIMIT_USER' => '1000',
            'FCC_RATE_LIMIT_GLOBAL' => '1000',
        ]);

        $this->assertSame(200, $this->request('HEAD', '/')['status'], 'HEAD should be routed like GET.');
        $home = $this->request('GET', '/');
        $this->assertTrue(str_contains($home['body'], '<html lang="tr-TR"'));
        $this->assertSame(404, $this->request('GET', '/.env')['status']);
        $this->assertSame('not_found', $this->request('GET', '/api/v1/unknown')['json']['error']['code']);
        $this->assertSame(401, $this->request('GET', '/api/v1/me')['status']);

        $login = $this->request('POST', '/api/v1/auth/login', ['email' => 'admin@example.com', 'password' => 'Http-Test-1!']);
        $this->assertSame(200, $login['status']);
        $this->assertSame('tr-TR', $login['json']['data']['user']['locale']);
        $session = ['X-CSRF-Token: ' . $login['json']['data']['csrfToken'], 'Cookie: ' . $login['cookie']];
        $this->assertSame(419, $this->request('POST', '/api/v1/auth/tokens', [], [$session[1]])['status'], 'CSRF token is required.');

        foreach (['not a date', gmdate('Y-m-d\TH:i:s\Z', time() - 60)] as $invalid) {
            $this->assertSame(422, $this->request('POST', '/api/v1/auth/tokens', ['expiresAt' => $invalid], $session)['status']);
        }
        $token = $this->request('POST', '/api/v1/auth/tokens', ['expiresAt' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600)], $session);
        $this->assertSame(201, $token['status']);
        $bearer = ['Authorization: Bearer ' . $token['json']['data']['token']];
        $this->assertSame(200, $this->request('GET', '/api/v1/me', null, $bearer)['status']);

        // Tokens stored in ISO 8601 by earlier versions must expire on time, not at midnight.
        $pdo = (new Database($dbPath))->pdo();
        $pdo->prepare('UPDATE api_tokens SET expires_at = ?')->execute([gmdate('Y-m-d\TH:i:s\Z', time() - 1)]);
        $this->assertSame(401, $this->request('GET', '/api/v1/me', null, $bearer)['status'], 'Expired token should be rejected.');
        $pdo->exec('UPDATE api_tokens SET expires_at = NULL');

        $tagId = (int) $this->request('POST', '/api/v1/tags', ['name' => 'demo'], $bearer)['json']['data']['tag']['id'];
        $this->assertSame(404, $this->request('POST', '/api/v1/scans/999/tags', ['tagIds' => [$tagId]], $bearer)['status']);
        $this->assertSame(404, $this->request('POST', '/api/v1/scans/999/cancel', [], $bearer)['status']);

        $scan = $this->request('POST', '/api/v1/scans', ['targets' => ['example.com'], 'keywords' => ['x']], $bearer);
        $this->assertSame('queued', $scan['json']['data']['scan']['status']);
        $scanId = (int) $scan['json']['data']['scan']['id'];
        $tags = $this->request('POST', "/api/v1/scans/$scanId/tags", ['tagIds' => [$tagId, 999]], $bearer);
        $this->assertSame(['demo'], array_column($tags['json']['data']['tags'], 'name'), 'Unknown tags should be skipped.');
        $this->assertSame([$scanId], array_map('intval', array_column((new TagService($pdo))->getScanJobsByTag($tagId), 'id')));
        $this->assertSame(200, $this->request('POST', "/api/v1/scans/$scanId/cancel", [], $bearer)['status']);
        $this->assertSame(409, $this->request('POST', "/api/v1/scans/$scanId/cancel", [], $bearer)['status']);

        foreach (['*.example.com', 'https://example.com/path', 'a b'] as $invalid) {
            $this->assertSame(422, $this->request('POST', '/api/v1/domain-policies', ['listType' => 'deny', 'domain' => $invalid], $session)['status'], $invalid);
        }
        $policy = $this->request('POST', '/api/v1/domain-policies', ['listType' => 'deny', 'domain' => 'https://Example.com/'], $session)['json']['data'];
        $this->assertSame('example.com', $policy['domain'], 'The stored host is the one that is compared.');
        $this->assertSame(200, $this->request('DELETE', '/api/v1/domain-policies/' . $policy['id'], null, $session)['status']);
        $this->assertSame(404, $this->request('DELETE', '/api/v1/domain-policies/' . $policy['id'], null, $session)['status']);

        // Broad rules would make every site look clean; changes leave a trace.
        foreach (['.', 'https?://', 'broken('] as $pattern) {
            $this->assertSame(422, $this->request('POST', '/api/v1/suppression-rules', ['name' => 'x', 'pattern' => $pattern], $session)['status'], $pattern);
        }
        $rule = $this->request('POST', '/api/v1/suppression-rules', ['name' => 'x', 'pattern' => 'royale', 'scopeDomain' => 'https://Example.com/'], $session)['json']['data']['id'];
        $this->assertSame(200, $this->request('POST', '/api/v1/suppression-rules/' . $rule . '/toggle', ['active' => false], $session)['status']);
        $rules = $this->request('GET', '/api/v1/suppression-rules', null, $session)['json']['data']['items'];
        $this->assertSame([0, 'example.com'], [(int) $rules[0]['is_active'], $rules[0]['scope_domain']]);
        $this->assertSame(404, $this->request('POST', '/api/v1/suppression-rules/999/toggle', ['active' => false], $session)['status']);
        $events = (new Database($dbPath))->pdo()->query('SELECT DISTINCT event FROM audit_logs')->fetchAll(\PDO::FETCH_COLUMN);
        $expected = ['scan.created', 'scan.cancelled', 'domain_policy.created', 'domain_policy.deleted', 'suppression_rule.created', 'suppression_rule.toggled'];
        $this->assertSame([], array_values(array_diff($expected, $events)), 'Changes must be recorded.');

        // Everybody can get the certificate, but only a report creates the key.
        $this->assertSame(404, $this->request('GET', '/api/v1/reports/certificate')['status']);
        $keyFile = $this->tmpDir() . '/keys/report-signing.pem';
        $certificate = (new ReportSigner($keyFile))->certificateOrCreate();
        chmod($keyFile, 0644);
        $this->assertSame([200, $certificate], array_values(array_intersect_key($this->request('GET', '/api/v1/reports/certificate'), ['status' => 1, 'body' => 1])));
        clearstatcache();
        $this->assertSame([0700, 0600], [fileperms(dirname($keyFile)) & 0777, fileperms($keyFile) & 0777]);

        // Limits are named; an oversized body is not even parsed.
        foreach ([['sync' => true, 'field' => 'syncChecks', 'count' => 51], ['sync' => false, 'field' => 'targets', 'count' => 1001]] as $case) {
            $targets = array_map(static fn (int $i): string => "t$i.example", range(1, $case['count']));
            $refused = $this->request('POST', '/api/v1/scans', ['targets' => $targets, 'keywords' => ['x'], 'sync' => $case['sync']], $bearer);
            $this->assertSame([422, 'limit_exceeded', $case['field']], [$refused['status'], $refused['json']['error']['code'], $refused['json']['error']['details']['field']]);
        }
        $this->assertSame(413, $this->request('POST', '/api/v1/scans', ['targets' => [str_repeat('x', 2100000)]], $bearer)['status']);

        // Unexpected failures keep the JSON envelope.
        $pdo->exec('ALTER TABLE tags RENAME TO tags_moved; CREATE TABLE tags (broken TEXT)');
        $error = $this->request('GET', '/api/v1/tags', null, $bearer);
        $this->assertSame(500, $error['status']);
        $this->assertSame('internal_error', $error['json']['error']['code'] ?? null);

        // Viewers are read-only, also through the legacy endpoint.
        $pdo->exec("UPDATE user_roles SET role_id = (SELECT id FROM roles WHERE name = 'viewer')");
        $this->assertSame(200, $this->request('GET', "/api/v1/scans/$scanId", null, $bearer)['status']);
        $this->assertSame(403, $this->request('POST', '/api/v1/scans', ['targets' => ['example.com']], $bearer)['status']);

        $legacy = $this->startServer($public . '/forbidden_checker.php', $public, ['FCC_DB_PATH' => $dbPath, 'FCC_APP_SECRET' => 'http-test', 'FCC_LOG_FILE' => $this->tmpDir() . '/http.log']);
        $this->base = $legacy;
        $this->assertSame(403, $this->request('POST', '/', ['domain' => ''], [...$bearer, 'X-Requested-With: XMLHttpRequest'])['status']);
    }

    /**
     * @param array<string, mixed>|null $body
     * @param array<int, string> $headers
     * @return array{status: int, body: string, json: mixed, cookie: string, headers: array<string, string>}
     */
    private function request(string $method, string $path, ?array $body = null, array $headers = []): array
    {
        return $this->http($this->base, $method, $path, $body, $headers);
    }
}
