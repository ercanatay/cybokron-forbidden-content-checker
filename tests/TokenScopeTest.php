<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use PDO;

/**
 * Asks every registered API route with every scope. A route that is missing in the table fails the
 * test, so a new endpoint cannot be added without deciding what a token may do with it.
 */
final class TokenScopeTest extends TestCase
{
    /** Scope a token needs; "any" valid token, "none" for logins only, "public" without credentials. */
    private const ROUTES = [
        'GET /' => 'public',
        'GET /index.php' => 'public',
        'GET /forbidden_checker.php' => 'public',
        'POST /api/v1/auth/login' => 'public',
        'GET /api/v1/locales' => 'public',
        'GET /api/v1/healthz' => 'public',
        'GET /api/v1/readyz' => 'public',
        'GET /api/v1/metrics' => 'metrics:read',
        'GET /api/v1/me' => 'any',
        'POST /api/v1/auth/logout' => 'none',
        'POST /api/v1/auth/tokens' => 'none',
        'GET /api/v1/auth/tokens' => 'none',
        'DELETE /api/v1/auth/tokens/{id}' => 'none',
        'POST /api/v1/updates/approve' => 'none',
        'POST /api/v1/updates/revoke-approval' => 'none',
        'POST /api/v1/scans' => 'scan:write',
        'GET /api/v1/scans/{id}' => 'scan:read',
        'GET /api/v1/scans/{id}/results' => 'scan:read',
        'GET /api/v1/scans/{id}/diff/{baselineId}' => 'scan:read',
        'POST /api/v1/scans/{id}/cancel' => 'scan:write',
        'GET /api/v1/analytics/trends' => 'scan:read',
        'GET /api/v1/reports/{id}.{format}' => 'report:read',
        'GET /api/v1/reports/{id}.{format}.sig' => 'report:read',
        'GET /api/v1/reports/certificate' => 'public',
        'GET /api/v1/domain-policies' => 'scan:read',
        'POST /api/v1/domain-policies' => 'admin:write',
        'DELETE /api/v1/domain-policies/{id}' => 'admin:write',
        'GET /api/v1/suppression-rules' => 'scan:read',
        'POST /api/v1/suppression-rules' => 'scan:write',
        'POST /api/v1/suppression-rules/{id}/toggle' => 'scan:write',
        'GET /api/v1/scan-profiles' => 'scan:read',
        'POST /api/v1/scan-profiles' => 'scan:write',
        'GET /api/v1/keyword-sets' => 'scan:read',
        'POST /api/v1/keyword-sets' => 'scan:write',
        'GET /api/v1/updates/status' => 'scan:read',
        'POST /api/v1/updates/check' => 'admin:write',
        'POST /api/v1/sitemap/discover' => 'scan:write',
        'POST /api/v1/bulk-import' => 'scan:write',
        'GET /api/v1/tags' => 'scan:read',
        'POST /api/v1/tags' => 'scan:write',
        'DELETE /api/v1/tags/{id}' => 'admin:write',
        'POST /api/v1/scans/{id}/tags' => 'scan:write',
        'GET /api/v1/scans/{id}/tags' => 'scan:read',
        'GET /api/v1/schedules' => 'scan:read',
        'POST /api/v1/schedules' => 'scan:write',
        'POST /api/v1/schedules/{id}/toggle' => 'scan:write',
        'DELETE /api/v1/schedules/{id}' => 'admin:write',
        'GET /api/v1/dashboard' => 'scan:read',
    ];

    private string $base;
    private PDO $pdo;

    public function run(): void
    {
        $env = [
            'FCC_DB_PATH' => $this->tmpDir() . '/token-scope.sqlite',
            'FCC_LOG_FILE' => $this->tmpDir() . '/token-scope.log',
            'FCC_RATE_LIMIT_USER' => '10000',
            'FCC_RATE_LIMIT_GLOBAL' => '10000',
            'FCC_UPDATE_ENABLED' => '0',
            'FCC_API_TOKEN_DAYS' => '30',
            'FCC_API_TOKEN_MAX_DAYS' => '60',
        ];
        $public = dirname(__DIR__) . '/public';
        $this->base = $this->startServer($public . '/index.php', $public, $env);
        $session = $this->login();
        $this->pdo = (new Database($env['FCC_DB_PATH']))->pdo();

        $this->testScopeMatrix($session);
        $this->testLegacyEndpointNeedsScope($env, $session);
        $this->testIssuing($session);
        $this->testRevocation($session);
        $this->testRoleStillCounts($session);
    }

    /** @param array<int, string> $session */
    private function testScopeMatrix(array $session): void
    {
        preg_match_all("/->add\('(\w+)', '([^']+)'/", (string) file_get_contents(dirname(__DIR__) . '/src/bootstrap.php'), $routes, PREG_SET_ORDER);
        $registered = array_map(static fn (array $route): string => $route[1] . ' ' . $route[2], $routes);
        $expected = array_keys(self::ROUTES);
        sort($registered);
        sort($expected);
        $this->assertSame($expected, $registered, 'Decide in this test what a token may do with: ' . implode(', ', array_diff($registered, $expected)));

        $scopes = ['scan:read', 'scan:write', 'report:read', 'metrics:read', 'admin:write'];
        foreach ($scopes as $scope) {
            $bearer = $this->bearer($session, $scope);
            foreach (self::ROUTES as $route => $needed) {
                if ($needed === 'public') {
                    continue;
                }
                [$method, $path] = explode(' ', strtr($route, ['{id}.{format}' => '999.csv', '{id}' => '999', '{baselineId}' => '998']));
                $status = $this->http($this->base, $method, $path, $method === 'POST' ? [] : null, $bearer)['status'];
                $permitted = $needed === 'any' || $needed === $scope;
                $this->assertTrue(($status !== 403) === $permitted && $status !== 401, "$scope token, $route: $status");
            }
        }

        // Scopes of earlier versions were free text; they grant nothing.
        $bearer = $this->bearer($session, 'scan:read');
        foreach (['*', 'all', ''] as $stored) {
            $this->pdo->prepare('UPDATE api_tokens SET scope = ?')->execute([$stored]);
            $this->assertSame(403, $this->http($this->base, 'GET', '/api/v1/tags', null, $bearer)['status']);
        }
    }

    /**
     * @param array<string, string> $env
     * @param array<int, string> $session
     */
    private function testLegacyEndpointNeedsScope(array $env, array $session): void
    {
        $public = dirname(__DIR__) . '/public';
        $legacy = $this->startServer($public . '/forbidden_checker.php', $public, $env);
        $ajax = 'X-Requested-With: XMLHttpRequest';
        $this->assertSame(403, $this->http($legacy, 'POST', '/', ['domain' => ''], [...$this->bearer($session, 'report:read'), $ajax])['status']);
        $this->assertSame(400, $this->http($legacy, 'POST', '/', ['domain' => ''], [...$this->bearer($session, 'scan:write'), $ajax])['status']);
    }

    /** @param array<int, string> $session */
    private function testIssuing(array $session): void
    {
        foreach ([
            ['scope' => '*'], ['scope' => 'scan:read everything'], ['scope' => ''], ['name' => str_repeat('x', 101)],
            ['expiresAt' => gmdate('Y-m-d', time() + 61 * 86400)],
        ] as $body) {
            $this->assertSame(422, $this->http($this->base, 'POST', '/api/v1/auth/tokens', $body, $session)['status'], (string) json_encode($body));
        }

        $issued = $this->http($this->base, 'POST', '/api/v1/auth/tokens', [], $session)['json']['data'];
        $days = (strtotime($issued['expiresAt']) - time()) / 86400;
        $this->assertTrue($days > 29.9 && $days <= 30, 'Every token expires: ' . $issued['expiresAt']);
        $this->assertSame('scan:read scan:write report:read', $issued['scope']);
        $me = $this->http($this->base, 'GET', '/api/v1/me', null, ['Authorization: Bearer ' . $issued['token']])['json']['data'];
        $this->assertSame(['scan:read', 'scan:write', 'report:read'], $me['user']['scopes']);
    }

    /** @param array<int, string> $session */
    private function testRevocation(array $session): void
    {
        $issued = $this->http($this->base, 'POST', '/api/v1/auth/tokens', ['name' => 'leaked'], $session)['json']['data'];
        $bearer = ['Authorization: Bearer ' . $issued['token']];
        $path = '/api/v1/auth/tokens/' . $issued['id'];

        $list = $this->http($this->base, 'GET', '/api/v1/auth/tokens', null, $session);
        $this->assertSame('leaked', $list['json']['data']['items'][0]['name']);
        $this->assertTrue(!str_contains($list['body'], $issued['token']) && !str_contains($list['body'], 'hash'), 'The list must not contain credentials.');

        $this->assertSame(419, $this->http($this->base, 'DELETE', $path, null, [$session[1]])['status']);
        $this->assertSame(200, $this->http($this->base, 'GET', '/api/v1/me', null, $bearer)['status']);
        $this->assertSame(200, $this->http($this->base, 'DELETE', $path, null, $session)['status']);
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $bearer)['status'], 'A revoked token must stop at once.');
        $this->assertSame(404, $this->http($this->base, 'DELETE', $path, null, $session)['status']);
        $this->assertSame(1, (int) $this->pdo->query("SELECT COUNT(*) FROM audit_logs WHERE event = 'auth.token.revoked'")->fetchColumn());

        // An analyst manages own tokens only.
        $this->pdo->exec("INSERT INTO users (id, email, password_hash, display_name, created_at, updated_at) VALUES (50, 'other@example.com', '', '', '', '')");
        $this->pdo->exec("INSERT INTO api_tokens (id, user_id, name, token_hash, scope, created_at) VALUES (500, 50, 'foreign', 'h', 'scan:read', datetime('now'))");
        $this->setRole('analyst');
        $names = array_column($this->http($this->base, 'GET', '/api/v1/auth/tokens', null, $session)['json']['data']['items'], 'name');
        $this->assertTrue(!in_array('foreign', $names, true));
        $this->assertSame(404, $this->http($this->base, 'DELETE', '/api/v1/auth/tokens/500', null, $session)['status']);
        $this->assertSame(422, $this->http($this->base, 'POST', '/api/v1/auth/tokens', ['scope' => 'admin:write'], $session)['status']);
        $this->setRole('admin');
        $this->assertSame(200, $this->http($this->base, 'DELETE', '/api/v1/auth/tokens/500', null, $session)['status']);
    }

    /** @param array<int, string> $session */
    private function testRoleStillCounts(array $session): void
    {
        $bearer = $this->bearer($session, 'admin:write scan:write');
        $this->setRole('viewer');
        $this->assertSame(403, $this->http($this->base, 'POST', '/api/v1/domain-policies', ['listType' => 'deny', 'domain' => 'x.example'], $bearer)['status']);
        $this->assertSame(403, $this->http($this->base, 'POST', '/api/v1/scans', [], $bearer)['status']);
        $this->setRole('admin');
    }

    /** @return array<int, string> */
    private function login(): array
    {
        $login = $this->http($this->base, 'POST', '/api/v1/auth/login', ['email' => 'admin@example.com', 'password' => (string) getenv('FCC_ADMIN_PASSWORD')]);

        return ['X-CSRF-Token: ' . $login['json']['data']['csrfToken'], 'Cookie: ' . $login['cookie']];
    }

    /**
     * @param array<int, string> $session
     * @return array<int, string>
     */
    private function bearer(array $session, string $scope): array
    {
        $issued = $this->http($this->base, 'POST', '/api/v1/auth/tokens', ['scope' => $scope], $session);
        $this->assertSame(201, $issued['status'], $issued['body']);

        return ['Authorization: Bearer ' . $issued['json']['data']['token']];
    }

    private function setRole(string $role): void
    {
        $this->pdo->prepare('UPDATE user_roles SET role_id = (SELECT id FROM roles WHERE name = ?) WHERE user_id = 1')->execute([$role]);
    }
}
