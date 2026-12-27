<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Infrastructure\Audit\AuditLog;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Security\LoginThrottle;
use PDO;

/**
 * Guessing is slowed down, and visitors can neither lock users out nor fill the database.
 */
final class LoginProtectionTest extends TestCase
{
    private string $base;
    private PDO $pdo;

    public function run(): void
    {
        $dbPath = $this->tmpDir() . '/login-protection.sqlite';
        $public = dirname(__DIR__) . '/public';
        // Default limits: 300 requests in total, 120 per user or address.
        $this->base = $this->startServer($public . '/index.php', $public, [
            'FCC_DB_PATH' => $dbPath,
            'FCC_LOG_FILE' => $this->tmpDir() . '/login-protection.log',
            'FCC_TRUSTED_PROXIES' => '127.0.0.1',
            'FCC_APP_DEBUG' => '1',
            'FCC_APP_ENV' => 'development',
        ]);
        $this->http($this->base, 'GET', '/');
        $this->pdo = (new Database($dbPath))->pdo();

        $this->testFloodDoesNotLockUsersOut();
        $this->testMalformedLoginsAreNotRecorded();
        $this->testGuessingIsSlowedDown();
        $this->testAccountLimitSparesTheOwner();
        $this->testAuditLogIsBounded();
        $this->testClientAddress();
    }

    private function testFloodDoesNotLockUsersOut(): void
    {
        $login = $this->login(['X-Forwarded-For: 198.51.100.1']);
        $cookie = ['Cookie: ' . $login['cookie'], 'X-Forwarded-For: 198.51.100.1'];

        $statuses = [];
        for ($i = 0; $i < 310; $i++) {
            $statuses[] = $this->http($this->base, 'POST', '/api/v1/auth/login', [], ['X-Forwarded-For: 203.0.113.9'])['status'];
        }
        $counts = array_count_values($statuses);
        $this->assertSame([120, 190], [$counts[422] ?? 0, $counts[429] ?? 0], 'One address has its own limit.');
        $this->assertSame(200, $this->http($this->base, 'GET', '/api/v1/me', null, $cookie)['status'], 'The flood must not lock out a logged-in user.');
        $this->assertSame(200, $this->login(['X-Forwarded-For: 198.51.100.2'])['status'], 'Rejected requests must not use up the limit of other visitors.');

        // Even a flood from many addresses stays with the visitors.
        $this->pdo->exec("INSERT OR REPLACE INTO rate_limits (bucket, hits, reset_at) VALUES ('global:visitors', 100000, " . (time() + 600) . ')');
        $this->assertSame(429, $this->login(['X-Forwarded-For: 198.51.100.3'])['status']);
        $this->assertSame(200, $this->http($this->base, 'GET', '/api/v1/me', null, $cookie)['status']);
        $this->reset();
    }

    private function testMalformedLoginsAreNotRecorded(): void
    {
        $count = fn (): int => (int) $this->pdo->query('SELECT COUNT(*) FROM audit_logs')->fetchColumn();
        $before = $count();
        foreach ([
            422 => [
                ['email' => str_repeat('a', 243) . '@example.com', 'password' => 'x'],
                ['email' => [], 'password' => 'x'],
                ['email' => 'a@example.com', 'password' => ['x']],
                ['email' => 'a@example.com', 'password' => str_repeat('x', 1025)],
                ['email' => 'a@example.com', 'password' => 'x', 'otpCode' => ['1']],
            ],
            413 => [['email' => str_repeat('a', 17000), 'password' => 'x']],
        ] as $status => $bodies) {
            foreach ($bodies as $body) {
                $answer = $this->http($this->base, 'POST', '/api/v1/auth/login', $body);
                $this->assertSame($status, $answer['status']);
                $this->assertTrue(is_array($answer['json']), 'The answer must be plain JSON: ' . substr($answer['body'], 0, 80));
            }
        }
        $this->assertSame($before, $count(), 'A malformed login leaves no entry.');
        $this->reset();
    }

    private function testGuessingIsSlowedDown(): void
    {
        $attempt = fn (string $email, string $password, string $ip = '203.0.113.20'): array => $this->http(
            $this->base,
            'POST',
            '/api/v1/auth/login',
            ['email' => $email, 'password' => $password],
            ['X-Forwarded-For: ' . $ip]
        );

        foreach (['admin@example.com', 'nobody@example.com'] as $email) {
            for ($i = 0; $i < 5; $i++) {
                $answer = $attempt($email, 'wrong');
                $this->assertSame([401, []], [$answer['status'], $answer['json']['error']['details']], 'Debug mode must not tell what was wrong.');
            }
            $answer = $attempt($email, (string) getenv('FCC_ADMIN_PASSWORD'));
            $this->assertSame([429, 'rate_limited'], [$answer['status'], $answer['json']['error']['code']], 'The right password has to wait as well.');
            $this->assertTrue((int) $answer['headers']['retry-after'] > 0 && (int) $answer['headers']['retry-after'] <= 30);
        }
        $this->assertSame(200, $attempt('admin@example.com', (string) getenv('FCC_ADMIN_PASSWORD'), '198.51.100.7')['status'], 'Other networks are not affected.');

        // After the wait the next failure costs twice the time; a success clears the record.
        $this->pdo->exec('UPDATE login_attempts SET locked_until = 0');
        $this->assertSame(401, $attempt('admin@example.com', 'wrong')['status']);
        $this->assertTrue((int) $attempt('admin@example.com', 'wrong')['headers']['retry-after'] > 30);
        $this->pdo->exec('UPDATE login_attempts SET locked_until = 0');
        $this->assertSame(200, $attempt('admin@example.com', (string) getenv('FCC_ADMIN_PASSWORD'))['status']);
        $this->assertSame(401, $attempt('admin@example.com', 'wrong')['status']);
        $this->assertSame(401, $attempt('admin@example.com', 'wrong')['status']);
        $this->reset();
    }

    private function testAccountLimitSparesTheOwner(): void
    {
        $throttle = new LoginThrottle($this->pdo);
        for ($i = 0; $i < 20; $i++) {
            $this->assertSame(0, $throttle->begin('a@example.com', 'network-' . $i, false));
        }
        $this->assertTrue($throttle->begin('a@example.com', 'network-new', false) > 0, 'Many networks together are limited too.');
        $this->assertSame(0, $throttle->begin('a@example.com', 'office', true), 'The network of the owner must stay open.');
        $this->assertSame(0, $throttle->begin('b@example.com', 'network-new', false));
        $this->reset();
    }

    private function testAuditLogIsBounded(): void
    {
        $audit = new AuditLog($this->pdo, 30);
        $audit->record(null, 'test.long', ['value' => str_repeat('ş', 5000), 'broken' => "\xFF"]);
        $this->assertTrue((int) $this->pdo->query("SELECT LENGTH(details_json) FROM audit_logs WHERE event = 'test.long'")->fetchColumn() < 600);

        $this->pdo->exec("INSERT INTO audit_logs (event, details_json, created_at) VALUES ('test.old', '{}', datetime('now', '-31 days'))");
        $this->pdo->exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 10500)
            INSERT INTO audit_logs (event, details_json, created_at) SELECT 'auth.login.failed', '{}', datetime('now') FROM n");
        $audit->prune();
        $this->assertSame(0, (int) $this->pdo->query("SELECT COUNT(*) FROM audit_logs WHERE event = 'test.old'")->fetchColumn());
        $this->assertSame(10000, (int) $this->pdo->query("SELECT COUNT(*) FROM audit_logs WHERE event = 'auth.login.failed'")->fetchColumn());
        $this->assertSame(1, (int) $this->pdo->query("SELECT COUNT(*) FROM audit_logs WHERE event = 'test.long'")->fetchColumn(), 'Other entries stay.');
    }

    private function testClientAddress(): void
    {
        $ip = static fn (string $remote, string $forwarded, array $proxies): string =>
            (new Request(['REMOTE_ADDR' => $remote, 'HTTP_X_FORWARDED_FOR' => $forwarded], [], [], [], [], '', $proxies))->ip();

        $this->assertSame('203.0.113.1', $ip('203.0.113.1', '1.2.3.4', []), 'The header alone proves nothing.');
        $this->assertSame('203.0.113.1', $ip('203.0.113.1', '1.2.3.4', ['10.0.0.0/8']));
        $this->assertSame('203.0.113.1', $ip('10.1.2.3', '1.2.3.4, 203.0.113.1', ['10.0.0.0/8']), 'Only the address seen by the proxy counts.');
        $this->assertSame('203.0.113.1', $ip('10.1.2.3', '203.0.113.1, 10.9.9.9', ['10.0.0.0/8']));
        $this->assertSame('10.1.2.3', $ip('10.1.2.3', 'junk', ['10.0.0.0/8']));
        $this->assertSame('10.1.2.3', $ip('10.1.2.3', '', ['10.0.0.0/8']));
        $this->assertSame('2001:db8::1', $ip('fd00::5', '2001:db8::1', ['fd00::/9', '10.0.0.0/8']));
        $this->assertSame(Request::networkOf('2001:db8::1'), Request::networkOf('2001:db8::ffff:2'));
        $this->assertSame('203.0.113.1', Request::networkOf('203.0.113.1'));
    }

    /**
     * @param array<int, string> $headers
     * @return array<string, mixed>
     */
    private function login(array $headers): array
    {
        return $this->http($this->base, 'POST', '/api/v1/auth/login', ['email' => 'admin@example.com', 'password' => (string) getenv('FCC_ADMIN_PASSWORD')], $headers);
    }

    private function reset(): void
    {
        $this->pdo->exec('DELETE FROM rate_limits');
        $this->pdo->exec('DELETE FROM login_attempts');
    }
}
