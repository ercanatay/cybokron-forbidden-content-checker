<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use PDO;

/**
 * Sessions follow the database, and requests of other sites are refused.
 */
final class SessionSecurityTest extends TestCase
{
    private string $base;
    private string $dir;
    private PDO $pdo;

    public function run(): void
    {
        $this->dir = $this->tmpDir() . '/session-security';
        mkdir($this->dir);
        $public = dirname(__DIR__) . '/public';
        $this->base = $this->startServer($public . '/index.php', $public, [
            'FCC_DB_PATH' => $this->dir . '/app.sqlite',
            'FCC_LOG_FILE' => $this->dir . '/app.log',
            'FCC_RATE_LIMIT_USER' => '1000',
            'FCC_RATE_LIMIT_GLOBAL' => '1000',
            'FCC_SESSION_IDLE_SEC' => '600',
            'FCC_SESSION_MAX_SEC' => '3600',
        ]);
        $this->http($this->base, 'GET', '/');
        $this->pdo = (new Database($this->dir . '/app.sqlite'))->pdo();

        $this->testAccountChangesApplyAtOnce();
        $this->testSessionLimits();
        $this->testStoredSessionIsNoCredential();
        $this->testAnonymousRequestsLeaveNoSession();
        $this->testCrossSiteRequests();
    }

    private function testAccountChangesApplyAtOnce(): void
    {
        $session = $this->login();
        $policy = ['listType' => 'deny', 'domain' => 'x.example'];
        $this->assertSame(201, $this->http($this->base, 'POST', '/api/v1/domain-policies', $policy, $session)['status']);

        $this->setRole('viewer');
        $this->assertSame(['viewer'], $this->http($this->base, 'GET', '/api/v1/me', null, $session)['json']['data']['user']['roles']);
        $this->assertSame(403, $this->http($this->base, 'POST', '/api/v1/domain-policies', $policy, $session)['status'], 'A lost role must not work in an old session.');
        $this->setRole('admin');

        $this->pdo->exec("UPDATE sessions SET revoked_at = datetime('now')");
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status'], 'A revoked session must end.');

        $session = $this->login();
        $this->pdo->exec('UPDATE users SET is_active = 0');
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status'], 'A disabled account must be signed out.');
        $this->assertSame(401, $this->http($this->base, 'POST', '/api/v1/auth/login', $this->credentials())['status']);
        $this->pdo->exec('UPDATE users SET is_active = 1');

        $session = $this->login();
        $this->pdo->exec("INSERT INTO users (id, email, password_hash, display_name, created_at, updated_at) VALUES (99, 'x@example.com', '', '', '', '')");
        $this->pdo->exec('UPDATE sessions SET user_id = 99');
        $this->pdo->exec('DELETE FROM users WHERE id = 99');
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status'], 'A deleted account must be signed out.');

        $session = $this->login();
        $this->assertSame(200, $this->http($this->base, 'POST', '/api/v1/auth/logout', [], $session)['status']);
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status']);
    }

    private function testSessionLimits(): void
    {
        $session = $this->login();
        $this->pdo->exec("UPDATE sessions SET last_seen_at = datetime('now', '-500 seconds')");
        $this->assertSame(200, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status']);
        $this->assertSame(0, (int) $this->pdo->query("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND last_seen_at < datetime('now', '-60 seconds')")->fetchColumn(), 'A request keeps the session alive.');
        $this->pdo->exec("UPDATE sessions SET last_seen_at = datetime('now', '-601 seconds')");
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status'], 'An idle session must end.');

        $session = $this->login();
        $this->pdo->exec("UPDATE sessions SET created_at = datetime('now', '-3601 seconds')");
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, $session)['status'], 'Every session must end some time after the login.');
    }

    private function testStoredSessionIsNoCredential(): void
    {
        $session = $this->login();
        $id = explode('=', $session[1], 2)[1];
        $stored = $this->pdo->query('SELECT session_id FROM sessions')->fetchAll(PDO::FETCH_COLUMN);
        $this->assertTrue(!in_array($id, $stored, true) && in_array(hash('sha256', $id), $stored, true), 'Only a hash of the session identifier may be stored.');

        // Session data of another application that knows our format, but not our database.
        $foreign = str_repeat('a', 26);
        file_put_contents($this->dir . '/sessions/sess_' . $foreign, 'fcc_user_id|i:1;user|a:1:{s:2:"id";i:1;}');
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, ['Cookie: fcc_session=' . $foreign])['status']);
    }

    private function testAnonymousRequestsLeaveNoSession(): void
    {
        $files = fn (): int => count(glob($this->dir . '/sessions/sess_*') ?: []);
        $before = $files();
        foreach (['/', '/api/v1/healthz', '/api/v1/metrics', '/api/v1/locales', '/api/v1/me'] as $path) {
            foreach ([[], ['Authorization: Bearer junk'], ['Cookie: fcc_session=chosen-by-somebody']] as $headers) {
                $this->assertSame(false, str_contains($this->http($this->base, 'GET', $path, null, $headers)['cookie'], 'chosen-by-somebody'));
            }
        }
        $this->assertSame($before, $files(), 'Anonymous requests must not create session files.');

        // Session fixation: the identifier of the visitor is not taken over.
        $login = $this->http($this->base, 'POST', '/api/v1/auth/login', $this->credentials(), ['Cookie: fcc_session=chosen-by-somebody']);
        $this->assertTrue($login['status'] === 200 && !str_contains($login['cookie'], 'chosen-by-somebody'));
    }

    private function testCrossSiteRequests(): void
    {
        [$csrf, $cookie] = $this->login();

        foreach (['/api/v1/bulk-import', '/api/v1/sitemap/discover', '/api/v1/tags'] as $path) {
            $this->assertSame(419, $this->http($this->base, 'POST', $path, [], [$cookie])['status'], $path . ' needs a CSRF token.');
            $this->assertSame(422, $this->http($this->base, 'POST', $path, [], [$cookie, $csrf])['status']);
        }

        $junk = $this->http($this->base, 'POST', '/api/v1/tags', ['name' => 'x'], [$cookie, 'Authorization: Bearer junk']);
        $this->assertSame(401, $junk['status'], 'An invalid token must neither fall back to the session nor skip the CSRF check.');

        $form = $this->http($this->base, 'POST', '/api/v1/auth/login', (string) json_encode($this->credentials()), ['Content-Type: text/plain']);
        $this->assertSame(415, $form['status'], 'A form of another site must not log in.');

        $again = $this->http($this->base, 'POST', '/api/v1/auth/login', $this->credentials(), [$cookie]);
        $this->assertTrue($again['json']['data']['csrfToken'] !== substr($csrf, strlen('X-CSRF-Token: ')), 'The CSRF token changes with the login.');
        $this->assertSame(401, $this->http($this->base, 'GET', '/api/v1/me', null, [$cookie])['status'], 'The identifier changes with the login.');
    }

    /** @return array{0: string, 1: string} CSRF and cookie header */
    private function login(): array
    {
        $login = $this->http($this->base, 'POST', '/api/v1/auth/login', $this->credentials());
        $this->assertSame(200, $login['status'], $login['body']);

        return ['X-CSRF-Token: ' . $login['json']['data']['csrfToken'], 'Cookie: ' . $login['cookie']];
    }

    /** @return array<string, string> */
    private function credentials(): array
    {
        return ['email' => 'admin@example.com', 'password' => (string) getenv('FCC_ADMIN_PASSWORD')];
    }

    private function setRole(string $role): void
    {
        $this->pdo->prepare('UPDATE user_roles SET role_id = (SELECT id FROM roles WHERE name = ?)')->execute([$role]);
    }
}
