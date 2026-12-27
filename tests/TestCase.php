<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

abstract class TestCase
{
    protected int $assertions = 0;
    private static ?string $tmpDir = null;

    /**
     * Shared temporary directory, removed when the process ends. Tests must not write
     * to storage/, which belongs to the real installation.
     */
    protected function tmpDir(): string
    {
        if (self::$tmpDir === null) {
            $dir = sys_get_temp_dir() . '/fcc-tests-' . bin2hex(random_bytes(6));
            mkdir($dir, 0775, true);
            register_shutdown_function(static function () use ($dir): void {
                $iterator = new \RecursiveIteratorIterator(
                    new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
                    \RecursiveIteratorIterator::CHILD_FIRST
                );
                foreach ($iterator as $item) {
                    $item->isDir() && !$item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
                }
                @rmdir($dir);
            });
            self::$tmpDir = $dir;
        }

        return self::$tmpDir;
    }

    /**
     * Starts PHP's built-in server on a free local port; it is stopped when the process ends.
     *
     * @param array<string, string> $env
     * @return string Base URL without trailing slash
     */
    protected function startServer(string $router, string $docRoot, array $env = []): string
    {
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $address = (string) stream_socket_get_name($probe, false);
        fclose($probe);

        $log = $this->tmpDir() . '/server.log';
        $process = proc_open(
            [PHP_BINARY, '-S', $address, '-t', $docRoot, $router],
            [['pipe', 'r'], ['file', $log, 'a'], ['file', $log, 'a']],
            $pipes,
            null,
            $env + getenv()
        );
        register_shutdown_function(static function () use ($process): void {
            proc_terminate($process);
            proc_close($process);
        });

        for ($i = 0; $i < 100; $i++) {
            $socket = @stream_socket_client('tcp://' . $address, $errno, $error, 1);
            if ($socket !== false) {
                fclose($socket);
                return 'http://' . $address;
            }
            usleep(50000);
        }

        throw new \RuntimeException('Test server did not start.');
    }

    /**
     * @param array<string, mixed>|string|null $body Arrays are sent as JSON
     * @param array<int, string> $headers
     * @return array{status: int, body: string, json: mixed, cookie: string, headers: array<string, string>}
     */
    protected function http(string $base, string $method, string $path, array|string|null $body = null, array $headers = []): array
    {
        $cookie = '';
        $received = [];
        $ch = curl_init($base . $path);
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_NOBODY => $method === 'HEAD',
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 20,
            CURLOPT_PROXY => '',
            CURLOPT_HTTPHEADER => [...$headers, ...(preg_grep('/^Content-Type:/i', $headers) ? [] : ['Content-Type: application/json'])],
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$cookie, &$received): int {
                if (preg_match('/^Set-Cookie:\s*([^;]+)/i', $line, $matches) === 1) {
                    $cookie = $matches[1];
                } elseif (str_contains($line, ':')) {
                    [$name, $value] = explode(':', $line, 2);
                    $received[strtolower($name)] = trim($value);
                }
                return strlen($line);
            },
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, is_array($body) ? json_encode($body) : $body);
        }
        $response = (string) curl_exec($ch);

        return [
            'status' => (int) curl_getinfo($ch, CURLINFO_HTTP_CODE),
            'body' => $response,
            'json' => json_decode($response, true),
            'cookie' => $cookie,
            'headers' => $received,
        ];
    }

    protected function assertTrue(bool $condition, string $message = 'Expected condition to be true'): void
    {
        $this->assertions++;
        if (!$condition) {
            throw new \RuntimeException($message);
        }
    }

    protected function assertSame(mixed $expected, mixed $actual, string $message = ''): void
    {
        $this->assertions++;
        if ($expected !== $actual) {
            $msg = $message !== '' ? $message : sprintf('Expected %s but got %s', var_export($expected, true), var_export($actual, true));
            throw new \RuntimeException($msg);
        }
    }

    protected function assertNotNull(mixed $actual, string $message = 'Expected value not to be null'): void
    {
        $this->assertions++;
        if ($actual === null) {
            throw new \RuntimeException($message);
        }
    }

    public function assertionCount(): int
    {
        return $this->assertions;
    }
}
