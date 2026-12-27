<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

/**
 * The .htaccess files under a real Apache, with the right document root and with the project
 * directory set by mistake. Skipped where no Apache is installed.
 */
final class ApacheAccessTest extends TestCase
{
    public function run(): void
    {
        [$httpd, $modules] = $this->apache();
        if ($httpd === null) {
            fwrite(STDOUT, "No Apache found, the .htaccess files are not tested.\n");
            return;
        }

        $project = dirname(__DIR__);
        $site = $this->tmpDir() . '/apache-site';
        foreach (['/public/assets', '/storage', '/.git', '/src'] as $directory) {
            mkdir($site . $directory, 0755, true);
        }
        copy($project . '/.htaccess', $site . '/.htaccess');
        copy($project . '/public/.htaccess', $site . '/public/.htaccess');
        foreach (['/.env', '/storage/checker.sqlite', '/.git/config', '/src/App.php', '/composer.json'] as $secret) {
            file_put_contents($site . $secret, 'SECRET');
        }
        file_put_contents($site . '/public/index.php', 'FRONT CONTROLLER');
        file_put_contents($site . '/public/assets/app.css', 'ASSET');
        file_put_contents($site . '/forbidden_checker.php', 'LEGACY');

        $right = $this->startApache($httpd, $modules, $site . '/public');
        $this->assertSame([200, 'ASSET'], $this->get($right, '/assets/app.css'));
        $this->assertSame('nosniff', $this->http($right, 'GET', '/assets/app.css')['headers']['x-content-type-options'] ?? '');
        foreach (['/', '/api/v1/healthz', '/.env', '/storage/checker.sqlite'] as $path) {
            $this->assertSame([200, 'FRONT CONTROLLER'], $this->get($right, $path), $path . ' belongs to the application.');
        }

        $mistaken = $this->startApache($httpd, $modules, $site);
        foreach (['/', '/.env', '/%2eenv', '/storage/checker.sqlite', '/storage/', '/public/../.env', '/.git/config', '/src/App.php', '/composer.json', '/.htaccess', '/public%2f..%2f.env', '/forbidden_checker.php/x'] as $path) {
            [$status, $body] = $this->get($mistaken, $path);
            $this->assertTrue($status >= 400 && !str_contains($body, 'SECRET'), $path . ' must not be served: ' . $status);
        }
        $this->assertSame([200, 'ASSET'], $this->get($mistaken, '/public/assets/app.css'));
        $this->assertSame([200, 'LEGACY'], $this->get($mistaken, '/forbidden_checker.php'));
    }

    /** @return array{0: int, 1: string} */
    private function get(string $base, string $path): array
    {
        $ch = curl_init($base . $path);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_PATH_AS_IS => true, CURLOPT_TIMEOUT => 10, CURLOPT_PROXY => '']);
        $body = (string) curl_exec($ch);

        return [(int) curl_getinfo($ch, CURLINFO_HTTP_CODE), $body];
    }

    /** @return array{0: string|null, 1: string} */
    private function apache(): array
    {
        foreach (['/usr/sbin/httpd' => '/usr/libexec/apache2', '/usr/sbin/apache2' => '/usr/lib/apache2/modules'] as $httpd => $modules) {
            if (is_executable($httpd) && is_file($modules . '/mod_rewrite.so')) {
                return [$httpd, $modules];
            }
        }

        return [null, ''];
    }

    private function startApache(string $httpd, string $modules, string $docRoot): string
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $address = (string) stream_socket_get_name($probe, false);
        fclose($probe);

        $directory = $this->tmpDir() . '/apache-' . bin2hex(random_bytes(3));
        mkdir($directory);
        $config = "ServerRoot \"$directory\"\nServerName localhost\nListen $address\nPidFile \"$directory/pid\"\nErrorLog \"$directory/error.log\"\n";
        foreach (['mpm_prefork', 'unixd', 'authz_core', 'dir', 'mime', 'headers', 'rewrite'] as $name) {
            if (is_file("$modules/mod_$name.so")) {
                $config .= "LoadModule {$name}_module \"$modules/mod_$name.so\"\n";
            }
        }
        $config .= "Mutex \"file:$directory\"\nTypesConfig /dev/null\nDirectoryIndex index.php\nDocumentRoot \"$docRoot\"\n"
            . "<Directory \"" . $this->tmpDir() . "\">\n  AllowOverride All\n  Require all granted\n</Directory>\n";
        file_put_contents($directory . '/httpd.conf', $config);

        $process = proc_open([$httpd, '-X', '-f', $directory . '/httpd.conf'], [['file', '/dev/null', 'r'], ['file', $directory . '/out.log', 'a'], ['file', $directory . '/out.log', 'a']], $pipes);
        register_shutdown_function(static function () use ($process): void {
            proc_terminate($process);
            proc_close($process);
        });
        for ($i = 0; $i < 100; $i++) {
            $socket = @stream_socket_client('tcp://' . $address, $code, $message, 0.2);
            if ($socket !== false) {
                fclose($socket);
                return 'http://' . $address;
            }
            usleep(50000);
        }

        throw new \RuntimeException('Apache did not start: ' . file_get_contents($directory . '/out.log') . @file_get_contents($directory . '/error.log'));
    }
}
