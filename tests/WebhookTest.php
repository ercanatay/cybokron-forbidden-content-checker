<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Config;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Notification\NotificationService;
use ForbiddenChecker\Infrastructure\Notification\WebhookSigner;
use ForbiddenChecker\Infrastructure\Security\SafeHttpClient;
use ForbiddenChecker\Infrastructure\Security\SsrfGuard;
use ForbiddenChecker\Support\ConfigurationException;
use PDO;

/**
 * Webhooks are signed, repeated after temporary failures, and go to nothing but the configured
 * address. The receiver is a local server that records what it gets.
 */
final class WebhookTest extends TestCase
{
    private const SECRET = 'a-shared-secret-of-32-characters';

    private PDO $pdo;
    private string $received;
    private string $base;
    private string $log;

    public function run(): void
    {
        $this->received = $this->tmpDir() . '/webhooks-received';
        $this->log = $this->tmpDir() . '/webhooks.log';
        $router = $this->tmpDir() . '/webhooks.php';
        file_put_contents($router, '<?php
            $file = ' . var_export($this->received, true) . ';
            file_put_contents($file, json_encode(["path" => $_SERVER["REQUEST_URI"], "method" => $_SERVER["REQUEST_METHOD"], "headers" => array_change_key_case(getallheaders()), "body" => file_get_contents("php://input")]) . "\n", FILE_APPEND);
            $count = count(file($file));
            if ($_SERVER["REQUEST_URI"] === "/flaky" && $count < 3) { http_response_code($count === 1 ? 503 : 429); exit; }
            if ($_SERVER["REQUEST_URI"] === "/down") { http_response_code(500); exit; }
            if ($_SERVER["REQUEST_URI"] === "/refused") { http_response_code(400); }
            if ($_SERVER["REQUEST_URI"] === "/moved") { header("Location: /ok", true, 307); exit; }
            echo str_repeat("internal answer ", 100000);
        ');
        $this->base = $this->startServer($router, $this->tmpDir());

        $this->pdo = (new Database($this->tmpDir() . '/webhooks.sqlite'))->pdo();
        (new Migrator($this->pdo, dirname(__DIR__) . '/database/schema.sql'))->migrate();
        $this->pdo->exec("INSERT INTO scan_jobs (id, created_by, status, keywords_json, exclude_keywords_json, options_json, created_at, updated_at) VALUES (7, 1, 'completed', '[]', '[]', '{}', '', '')");

        $this->testSignature();
        $this->testSecretOfOneWebhook();
        $this->testRetries();
        $this->testAddressIsChecked();
        $this->testSettings();
    }

    private function testSignature(): void
    {
        $log = $this->notify($this->base . '/ok');
        [$request] = $this->requests();
        $this->assertSame(['POST', '/ok', 'application/json'], [$request['method'], $request['path'], $request['headers']['content-type']]);
        $this->assertSame(['event' => 'scan.completed', 'scanJobId' => 7, 'payload' => ['status' => 'completed', 'site' => 'ş']], json_decode($request['body'], true));
        $this->assertTrue($this->isSignedWith(self::SECRET, $request), 'The receiver must be able to check the sender.');
        $this->assertTrue(!$this->isSignedWith('another-secret', $request));
        $this->assertTrue(!$this->isSignedWith(self::SECRET, ['body' => $request['body'] . ' '] + $request), 'The body is covered.');
        $this->assertTrue(abs(time() - (int) $request['headers']['webhook-timestamp']) < 10);

        $this->assertSame(['sent', ['eventId' => $request['headers']['webhook-id'], 'attempts' => 1, 'httpCode' => 200, 'error' => null]], $log, 'The answer of the receiver is not kept.');

        // Example of the specification (standardwebhooks.com).
        $this->assertSame(
            'webhook-signature: v1,' . base64_encode(hash_hmac('sha256', 'msg_1.1614265330.{"test": 2432232314}', (string) base64_decode('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'), true)),
            WebhookSigner::headers('whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw', 'msg_1', 1614265330, '{"test": 2432232314}')[2]
        );
    }

    private function testSecretOfOneWebhook(): void
    {
        $this->pdo->prepare('INSERT INTO webhooks (url, secret) VALUES (?, ?), (?, NULL)')->execute([$this->base . '/own', 'secret-of-this-receiver', $this->base . '/common']);
        $this->notify('');
        [$own, $common] = $this->requests();
        $this->assertTrue($this->isSignedWith('secret-of-this-receiver', $own) && !$this->isSignedWith(self::SECRET, $own));
        $this->assertTrue($this->isSignedWith(self::SECRET, $common), 'There is no unsigned webhook.');
        $this->pdo->exec('DELETE FROM webhooks');
    }

    private function testRetries(): void
    {
        [$status, $details] = $this->notify($this->base . '/flaky', 2);
        $requests = $this->requests();
        $this->assertSame(['sent', 3, 3], [$status, $details['attempts'], count($requests)]);
        $this->assertSame(1, count(array_unique(array_map(static fn (array $r): string => $r['headers']['webhook-id'], $requests))), 'Repeated attempts are the same event.');
        foreach ($requests as $request) {
            $this->assertTrue($this->isSignedWith(self::SECRET, $request));
        }

        foreach ([['/down', 1, 2, 'HTTP_500', 500], ['/refused', 2, 1, 'HTTP_400', 400], ['/moved', 2, 1, 'Redirects are not followed.', 0]] as [$path, $retries, $attempts, $error, $code]) {
            [$status, $details] = $this->notify($this->base . $path, $retries);
            $this->assertSame(['failed', $attempts, $error, $code], [$status, $details['attempts'], $details['error'], $details['httpCode']], $path);
            $this->assertSame($attempts, count($this->requests()), $path);
        }
        $this->assertTrue(str_contains((string) file_get_contents($this->log), 'A webhook could not be delivered.'));
        $this->assertTrue(!str_contains((string) file_get_contents($this->log), $this->base), 'Addresses of webhooks can contain passwords.');
    }

    private function testAddressIsChecked(): void
    {
        $dns = static fn (string $host): array => [$host === 'public.example' ? '8.8.8.8' : '127.0.0.1'];
        $port = parse_url($this->base, PHP_URL_PORT);
        $closed = new SafeHttpClient(new SsrfGuard(false, $dns, internalHosts: ['hooks.internal'], requireHttps: true), 5);

        foreach ([
            $this->base . '/ok' => 'Only HTTPS',
            "https://127.0.0.1:$port/ok" => 'private or reserved',
            "https://rebound.example:$port/ok" => 'private or reserved',
            "https://[::ffff:127.0.0.1]:$port/ok" => 'private or reserved',
            'http://public.example/' => 'Only HTTPS',
            'file:///etc/passwd' => 'Only HTTP(S)',
            'gopher://hooks.internal/' => 'Only HTTP(S)',
        ] as $url => $error) {
            [$status, $details] = $this->notify($url, 2, $closed);
            $this->assertTrue($status === 'failed' && $details['attempts'] === 1 && str_contains($details['error'], $error), $url . ': ' . $details['error']);
        }
        $this->assertSame([], $this->requests(), 'Nothing may reach the internal server.');

        $this->assertSame('sent', $this->notify("http://hooks.internal:$port/ok", 0, $closed)[0], 'A named receiver may be internal.');
        $this->assertSame(1, count($this->requests()));
    }

    private function testSettings(): void
    {
        $load = function (string $name, string $value): array {
            putenv($name . '=' . $value);
            try {
                return Config::load($this->tmpDir() . '/webhook-root');
            } catch (ConfigurationException $e) {
                return ['error' => $e->getMessage()];
            } finally {
                putenv($name);
            }
        };
        $this->assertSame(['n8n.internal', '10.0.0.5', '::1'], $load('FCC_WEBHOOK_INTERNAL_HOSTS', 'N8N.internal, 10.0.0.5 [::1]')['webhook_internal_hosts']);
        $this->assertTrue(isset($load('FCC_WEBHOOK_INTERNAL_HOSTS', 'http://n8n.internal')['error']));
        $this->assertSame(self::SECRET, $load('FCC_WEBHOOK_SECRET', self::SECRET)['webhook_secret']);
        foreach (['short', 'whsec_c2hvcnQ=', 'whsec_not base64 at all, really'] as $secret) {
            $this->assertTrue(str_starts_with($load('FCC_WEBHOOK_SECRET', $secret)['error'] ?? '', 'FCC_WEBHOOK_SECRET'), $secret);
        }

        $derived = WebhookSigner::derivedSecret('one');
        $this->assertTrue(WebhookSigner::isUsableSecret($derived) && $derived === WebhookSigner::derivedSecret('one') && $derived !== WebhookSigner::derivedSecret('two'));
        $process = proc_open([PHP_BINARY, dirname(__DIR__) . '/bin/keys.php', 'webhook-secret'], [1 => ['pipe', 'w']], $pipes, null, [
            'FCC_APP_SECRET' => 'one', 'FCC_DB_PATH' => $this->tmpDir() . '/webhooks.sqlite', 'FCC_LOG_FILE' => $this->log,
        ] + getenv());
        $this->assertSame($derived, trim((string) stream_get_contents($pipes[1])), 'The administrator can look the secret up.');
        proc_close($process);
    }

    /** @return array{0: string, 1: array<string, mixed>} Status and details of the last notification */
    private function notify(string $url, int $retries = 0, ?SafeHttpClient $client = null): array
    {
        $client ??= new SafeHttpClient(new SsrfGuard(true, requireHttps: true), 5);
        (new NotificationService($this->pdo, new Logger($this->log), $client, $url, self::SECRET, $retries, false, ''))
            ->notifyScanCompleted(7, ['status' => 'completed', 'site' => 'ş']);
        $row = $this->pdo->query('SELECT status, response_payload FROM notifications ORDER BY id DESC LIMIT 1')->fetchAll()[0];

        return [$row['status'], json_decode($row['response_payload'], true)];
    }

    /** Checks a request in the way a receiver does. */
    private function isSignedWith(string $secret, array $request): bool
    {
        $signed = $request['headers']['webhook-id'] . '.' . $request['headers']['webhook-timestamp'] . '.' . $request['body'];

        return hash_equals('v1,' . base64_encode(hash_hmac('sha256', $signed, $secret, true)), $request['headers']['webhook-signature']);
    }

    /** @return array<int, array<string, mixed>> Requests since the last call */
    private function requests(): array
    {
        $lines = is_file($this->received) ? file($this->received) : [];
        @unlink($this->received);

        return array_map(static fn (string $line): array => json_decode($line, true), $lines ?: []);
    }
}
