<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Config;
use ForbiddenChecker\Domain\Auth\AuthService;
use ForbiddenChecker\Domain\Auth\TotpService;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Support\ConfigurationException;

final class ConfigTest extends TestCase
{
    public function run(): void
    {
        $env = array_filter(getenv(), static fn (string $name): bool => str_starts_with($name, 'FCC_'), ARRAY_FILTER_USE_KEY);
        try {
            $this->testDotEnvIsLoaded();
            $this->testAdminSeedUsesDotEnv();
            $this->testExampleKeysAreRead();
            $this->testAllowedPorts();
        } finally {
            $this->clearEnv();
            foreach ($env as $name => $value) {
                putenv($name . '=' . $value);
            }
        }
    }

    private function testDotEnvIsLoaded(): void
    {
        $root = $this->projectRoot(implode("\n", [
            '# comment',
            'FCC_APP_NAME="My Checker"',
            "FCC_APP_SECRET='p#a!s\$s=w \"x'",
            'FCC_DEFAULT_LOCALE=tr-TR',
            'FCC_DB_PATH=storage/custom.sqlite',
            'FCC_LOG_FILE=/var/log/fcc.log',
            'FCC_MAX_RETRIES=0',
            'FCC_UPDATE_ENABLED=0',
            'FCC_UPDATE_REQUIRE_APPROVAL=0',
            'FCC_REQUEST_TIMEOUT=7',
            'FCC_WEBHOOK_URL=',
        ]));

        // The process environment wins over the file.
        putenv('FCC_REQUEST_TIMEOUT=9');

        $config = Config::load($root);

        $this->assertSame('My Checker', $config['app_name']);
        $this->assertSame('p#a!s$s=w "x', $config['app_secret']);
        $this->assertSame('tr-TR', $config['default_locale']);
        $this->assertSame($root . '/storage/custom.sqlite', $config['db_path'], 'Relative paths must not depend on the working directory.');
        $this->assertSame('/var/log/fcc.log', $config['log_file']);
        $this->assertSame(0, $config['max_retries'], 'An explicit 0 must not fall back to the default.');
        $this->assertSame(false, $config['update_enabled']);
        $this->assertSame(false, $config['update_require_approval']);
        $this->assertSame(9, $config['request_timeout']);
        $this->assertSame('', $config['webhook_url']);
        $this->assertTrue(is_dir($root . '/storage/logs') && is_dir($root . '/storage/reports'), 'Storage directories should be created.');
    }

    private function testAdminSeedUsesDotEnv(): void
    {
        $root = $this->projectRoot("FCC_ADMIN_EMAIL=Admin@Example.Test\nFCC_ADMIN_PASSWORD='Secret!\$1-long'\nFCC_DEFAULT_LOCALE=tr-TR\n");
        $config = Config::load($root);

        $db = new Database((string) $config['db_path']);
        (new Migrator($db->pdo(), dirname(__DIR__) . '/database/schema.sql'))->migrate();

        $auth = new AuthService($db->pdo(), new Logger((string) $config['log_file']), new TotpService(), 'fcc_test', 'secret');
        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
        $user = $auth->login('Admin@Example.Test', 'Secret!$1-long', null, '127.0.0.1', 'test');
        session_destroy();

        $this->assertSame('admin@example.test', $user['email']);
        $this->assertSame('tr-TR', $user['locale']);
        $this->assertSame(['admin'], $user['roles']);
    }

    private function testExampleKeysAreRead(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__) . '/src/Config.php')
            . (string) file_get_contents(dirname(__DIR__) . '/src/Infrastructure/Db/Migrator.php');

        preg_match_all('/^(FCC_\w+)=/m', (string) file_get_contents(dirname(__DIR__) . '/.env.example'), $matches);
        $this->assertTrue(count($matches[1]) > 0);
        foreach ($matches[1] as $key) {
            $this->assertTrue(str_contains($source, "'" . $key . "'"), 'Documented but unused setting: ' . $key);
        }
    }

    private function testAllowedPorts(): void
    {
        foreach (['' => [80, 443], '80, 8443' => [80, 8443], '*' => null] as $value => $expected) {
            $this->assertSame($expected, Config::load($this->projectRoot('FCC_ALLOWED_PORTS=' . $value))['allowed_ports'], 'Ports: ' . $value);
        }
        foreach (['80;443', '0', '65536', '8000-8999', '-1'] as $value) {
            try {
                Config::load($this->projectRoot('FCC_ALLOWED_PORTS=' . $value));
                $error = '';
            } catch (ConfigurationException $e) {
                $error = $e->getMessage();
            }
            $this->assertTrue(str_starts_with($error, 'FCC_ALLOWED_PORTS'), 'A mistake must be named, not ignored: ' . $value);
        }
    }

    private function projectRoot(string $env): string
    {
        $this->clearEnv();
        $root = $this->tmpDir() . '/config-' . bin2hex(random_bytes(4));
        mkdir($root, 0775, true);
        file_put_contents($root . '/.env', $env);

        return $root;
    }

    private function clearEnv(): void
    {
        foreach (array_keys(getenv()) as $name) {
            if (str_starts_with((string) $name, 'FCC_')) {
                putenv((string) $name);
            }
        }
    }
}
