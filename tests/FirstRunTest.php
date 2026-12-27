<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\App;
use ForbiddenChecker\Config;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Support\ConfigurationException;

/**
 * No installation may start with credentials that are printed in the repository.
 */
final class FirstRunTest extends TestCase
{
    public function run(): void
    {
        $email = getenv('FCC_ADMIN_EMAIL');
        $password = (string) getenv('FCC_ADMIN_PASSWORD');
        try {
            $this->testPublishedPasswordIsRefused();
            putenv('FCC_ADMIN_PASSWORD=' . $password);
            $this->testAdministratorIsCreatedOnlyOnce();
        } finally {
            putenv('FCC_ADMIN_PASSWORD=' . $password);
            putenv($email === false ? 'FCC_ADMIN_EMAIL' : 'FCC_ADMIN_EMAIL=' . $email);
        }
        $this->testPublishedSecretIsRefused();
        $this->testExamplesHaveNoCredentials();
        $this->testUserCommand();
    }

    private function testPublishedPasswordIsRefused(): void
    {
        foreach (['', 'admin123!ChangeNow', 'short'] as $value) {
            putenv('FCC_ADMIN_PASSWORD' . ($value === '' ? '' : '=' . $value));
            $pdo = $this->database();
            $this->assertRefused(fn () => $this->migrate($pdo), 'FCC_ADMIN_PASSWORD');
            $this->assertSame(0, (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn(), 'No account may be created.');
        }
    }

    private function testAdministratorIsCreatedOnlyOnce(): void
    {
        $pdo = $this->database();
        $this->migrate($pdo);
        $this->assertSame('admin', $pdo->query('SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id')->fetchColumn());

        // Neither a renamed account nor a lost .env brings the administrator back.
        $pdo->exec("UPDATE users SET email = 'renamed@example.com'");
        $this->migrate($pdo);
        putenv('FCC_ADMIN_EMAIL=other@example.com');
        putenv('FCC_ADMIN_PASSWORD');
        $this->migrate($pdo);
        $this->assertSame(['renamed@example.com'], $pdo->query('SELECT email FROM users')->fetchAll(\PDO::FETCH_COLUMN));
    }

    private function testPublishedSecretIsRefused(): void
    {
        $root = $this->tmpDir() . '/first-run';
        mkdir($root);
        $config = Config::load($root);
        foreach (['', 'change-me', 'change-me-in-production'] as $secret) {
            $this->assertRefused(fn () => new App(array_replace($config, ['app_secret' => $secret])), 'FCC_APP_SECRET');
        }

        $public = dirname(__DIR__) . '/public';
        $base = $this->startServer($public . '/index.php', $public, [
            'FCC_DB_PATH' => $root . '/refused.sqlite',
            'FCC_LOG_FILE' => $root . '/refused.log',
            'FCC_APP_SECRET' => 'change-me',
        ]);
        $body = (string) file_get_contents($base . '/api/v1/healthz', false, stream_context_create(['http' => ['ignore_errors' => true]]));
        $this->assertSame('setup_required', json_decode($body, true)['error']['code'] ?? null, $body);
        $this->assertTrue(!str_contains($body, 'change-me') && !str_contains($body, dirname(__DIR__)), 'The answer must not reveal settings or paths.');
    }

    private function testExamplesHaveNoCredentials(): void
    {
        $root = dirname(__DIR__);
        foreach (['.env.example', 'docker-compose.yml', 'README.md'] as $file) {
            $text = (string) file_get_contents($root . '/' . $file);
            $this->assertTrue(!str_contains($text, 'admin123!ChangeNow'), $file . ' must not contain a working password.');
            $this->assertSame(0, preg_match('/FCC_(?:APP_SECRET|ADMIN_PASSWORD)[=:][ "]*[\w-]/', $text), $file . ' must not contain a working secret.');
        }
    }

    private function testUserCommand(): void
    {
        $env = [
            'FCC_DB_PATH' => $this->tmpDir() . '/user-command.sqlite',
            'FCC_LOG_FILE' => $this->tmpDir() . '/user-command.log',
        ];
        $pdo = (new Database($env['FCC_DB_PATH']))->pdo();
        $this->migrate($pdo);
        $pdo->exec("INSERT INTO api_tokens (user_id, name, token_hash, scope, created_at) VALUES (1, 't', 'h', 's', datetime('now'))");

        $this->assertSame(1, $this->command(['password', 'admin@example.com'], $env, "admin123!ChangeNow\n"), 'The published password must stay refused.');
        $before = $pdo->query('SELECT password_hash FROM users')->fetchColumn();
        $this->assertSame(0, $this->command(['password', 'Admin@Example.com'], $env, "Another-Password-1\n"));
        $after = (string) $pdo->query('SELECT password_hash FROM users')->fetchColumn();
        $this->assertTrue($after !== $before && password_verify('Another-Password-1', $after));
        $this->assertSame(0, (int) $pdo->query('SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL')->fetchColumn(), 'Tokens end with the old password.');

        $this->assertSame(0, $this->command(['create', 'second@example.com', 'viewer'], $env, "Second-Password-1\n"));
        $this->assertSame(1, $this->command(['create', 'second@example.com', 'viewer'], $env, "Second-Password-1\n"));
        $this->assertSame(0, $this->command(['role', 'second@example.com', 'analyst'], $env, ''));
        $this->assertSame(1, $this->command(['role', 'second@example.com', 'root'], $env, ''));
        $this->assertSame('analyst', $pdo->query("SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = 2")->fetchColumn());
    }

    /**
     * @param array<int, string> $arguments
     * @param array<string, string> $env
     */
    private function command(array $arguments, array $env, string $input): int
    {
        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__) . '/bin/user.php', ...$arguments],
            [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']],
            $pipes,
            null,
            $env + getenv()
        );
        fwrite($pipes[0], $input);
        fclose($pipes[0]);

        return proc_close($process);
    }

    private function database(): \PDO
    {
        return (new Database($this->tmpDir() . '/first-run-' . bin2hex(random_bytes(4)) . '.sqlite'))->pdo();
    }

    private function migrate(\PDO $pdo): void
    {
        (new Migrator($pdo, dirname(__DIR__) . '/database/schema.sql'))->migrate();
    }

    private function assertRefused(callable $callback, string $setting): void
    {
        try {
            $callback();
        } catch (ConfigurationException $e) {
            $this->assertTrue(str_contains($e->getMessage(), $setting), $e->getMessage());
            return;
        }

        $this->assertTrue(false, 'Expected the start to be refused: ' . $setting);
    }
}
