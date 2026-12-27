<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Scan\SitemapDiscovery;
use ForbiddenChecker\Domain\Scan\UrlNormalizer;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Security\SafeHttpClient;
use ForbiddenChecker\Infrastructure\Security\SsrfGuard;
use ForbiddenChecker\Support\HostName;

/**
 * The checked address and the address of the connection must be the same, whatever the host looks
 * like. DNS is simulated; the only server is a local one that records its visitors.
 */
final class SafeHttpClientTest extends TestCase
{
    private string $hits;
    private int $port;

    public function run(): void
    {
        $this->hits = $this->tmpDir() . '/safe-http-hits';
        $router = $this->tmpDir() . '/safe-http.php';
        file_put_contents($router, '<?php
            file_put_contents(' . var_export($this->hits, true) . ', $_SERVER["HTTP_HOST"] . $_SERVER["REQUEST_URI"] . "\n", FILE_APPEND);
            if (str_starts_with($_SERVER["REQUEST_URI"], "/to?")) { header("Location: " . rawurldecode($_SERVER["QUERY_STRING"]), true, 302); exit; }
            if ($_SERVER["REQUEST_URI"] === "/bomb") { header("Content-Encoding: gzip"); echo gzencode(str_repeat("a", 3000000)); exit; }
            if ($_SERVER["REQUEST_URI"] === "/headers") { for ($i = 0; $i < 40; $i++) { header("X-$i: " . str_repeat("a", 2000)); } exit; }
            echo "internal";
        ');
        $this->port = (int) parse_url($this->startServer($router, $this->tmpDir()), PHP_URL_PORT);
        @unlink($this->hits);

        $this->testCanonicalHosts();
        $this->testPublicAddresses();
        $this->testRewrittenHostsDoNotReachTheServer();
        $this->testEveryRecordIsChecked();
        $this->testConnectionGoesToTheCheckedAddress();
        $this->testRedirectsAreChecked();
        $this->testSizeLimits();
    }

    private function testCanonicalHosts(): void
    {
        $this->assertTrue(function_exists('idn_to_ascii'), 'The intl extension is needed for this test.');
        foreach ([
            'Example.COM.' => 'example.com',
            'müller.example' => 'xn--mller-kva.example',
            "\u{00B9}27.0.0.1.dns.example" => '127.0.0.1.dns.example',
            "\u{FF11}\u{FF12}\u{FF17}.0.0.1" => '127.0.0.1',
            "127\u{3002}0\u{3002}0\u{3002}1" => '127.0.0.1',
            '0x7f000001' => '127.0.0.1',
            '2130706433' => '127.0.0.1',
            '0177.0.0.1' => '127.0.0.1',
            '127.1' => '127.0.0.1',
            '0X7F.0.0.0x1' => '127.0.0.1',
            '0x7f.1' => '127.0.0.1',
            '017700000001' => '127.0.0.1',
            '00000177.0.0.01' => '127.0.0.1',
            '127.0.1' => '127.0.0.1',
            '10.256' => '10.0.1.0',
            '172.16.65535' => '172.16.255.255',
            '0' => '0.0.0.0',
            '4294967295' => '255.255.255.255',
            '8.8.8.8.' => '8.8.8.8',
            // No address: too large, too many parts, wrong digits, a name before a number.
            '4294967296' => null,
            '0x100000000' => null,
            '0xffffffffffffffffffffffff' => null,
            '99999999999999999999999999' => null,
            '256.0.0.1' => null,
            '127.0.0.256' => null,
            '127.16777216' => null,
            '1.2.3.4.5' => null,
            '08.0.0.1' => null,
            '127.0.0.09' => null,
            '0x' => null,
            '127.0.0.0x' => null,
            'example.1' => null,
            'a.example.0x7f' => null,
            '1.2.3.example' => '1.2.3.example',
            '[127.0.0.1]' => null,
            '[0:0:0:0:0:0:0:1]' => '::1',
            '[2001:DB8:0::0001]' => '2001:db8::1',
            '[::1' => null,
            // The same server as the IPv4 address, so the same name for policies.
            '[::FFFF:127.0.0.1]' => '127.0.0.1',
            '[::ffff:8.8.8.8]' => '8.8.8.8',
            '[::ffff:808:808]' => '8.8.8.8',
            '[0:0:0:0:0:FFFF:0808:0808]' => '8.8.8.8',
            '[64:ff9b::8.8.8.8]' => '8.8.8.8',
            '[64:ff9b:1::808:808]' => '64:ff9b:1::808:808',
            '[::8.8.8.8]' => '::8.8.8.8',
            '::1' => null,
            '127%2e0.0.1.dns.example' => null,
            '%3127.0.0.1.dns.example' => null,
            'a b.example' => null,
            'a..example' => null,
            "a.example\n" => null,
            '[::1%25lo0]' => null,
            '' => null,
        ] as $host => $expected) {
            $this->assertSame($expected, HostName::canonical((string) $host), 'Host: ' . $host);
        }
    }

    private function testPublicAddresses(): void
    {
        foreach (['8.8.8.8', '192.0.1.1', '2606:4700::1111', '::ffff:8.8.8.8', '64:ff9b::808:808'] as $ip) {
            $this->assertTrue(SsrfGuard::isPublicIp($ip), 'Public: ' . $ip);
        }
        foreach ([
            '0.0.0.0', '10.0.0.1', '100.64.0.1', '100.100.100.200', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.0.0.1',
            '192.0.2.1', '192.88.99.1', '192.168.0.1', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '240.0.0.1', '255.255.255.255',
            '::', '::1', '::ffff:127.0.0.1', '::ffff:a00:1', '::7f00:1', '64:ff9b::7f00:1', '64:ff9b:1::1', '2001:db8::1', '2002:7f00:1::', 'fc00::1', 'fe80::1', 'ff02::1', 'junk',
        ] as $ip) {
            $this->assertTrue(!SsrfGuard::isPublicIp($ip), 'Not public: ' . $ip);
        }
    }

    private function testRewrittenHostsDoNotReachTheServer(): void
    {
        // What wildcard DNS services answer: the address in the name, or a harmless one for other spellings.
        $dns = static fn (string $host): array => [str_starts_with($host, '127.0.0.1.') ? '127.0.0.1' : '8.8.8.8'];
        $client = new SafeHttpClient(new SsrfGuard(false, $dns), 2);
        $sitemaps = new SitemapDiscovery($client, new UrlNormalizer(), new Logger($this->tmpDir() . '/safe-http.log'));

        foreach ([
            '127.0.0.1', 'localhost', '127.1', '0x7f.1', '0x7f000001', '0177.0.0.1', '2130706433', '[::1]', '[::ffff:127.0.0.1]', '[::ffff:7f00:1]',
            "\u{00B9}27.0.0.1.dns.example", "\u{FF11}27.0.0.1.dns.example", "127\u{FF0E}0.0.1.dns.example",
            '127%2e0.0.1.dns.example', '%31%32%37.0.0.1.dns.example', '127.0.0.1.dns.example.', 'user:pass@127.0.0.1', 'public.example\\@127.0.0.1',
        ] as $host) {
            $url = 'http://' . $host . ':' . $this->port . '/internal';
            $guard = $host === 'localhost' ? new SafeHttpClient(new SsrfGuard(), 2) : $client;
            $response = $guard->get($url, 1000);
            $this->assertTrue(!$response['success'] && str_starts_with((string) $response['error'], 'SSRF_BLOCK'), $host . ': ' . $response['error']);
            $this->assertSame([], $sitemaps->discover($url)['urls']);
        }
        $this->assertSame([], $this->visits(), 'No spelling may reach the internal server.');
    }

    private function testEveryRecordIsChecked(): void
    {
        foreach ([['8.8.8.8', '127.0.0.1'], ['8.8.8.8', '::1'], ['8.8.8.8', 'fd00::1'], []] as $addresses) {
            $client = new SafeHttpClient(new SsrfGuard(false, static fn (): array => $addresses), 2);
            $this->assertTrue(str_starts_with((string) $client->get('http://mixed.example/', 1000)['error'], 'SSRF_BLOCK'));
        }
    }

    private function testConnectionGoesToTheCheckedAddress(): void
    {
        // The names do not exist; only the address of the check leads to the server.
        $client = new SafeHttpClient(new SsrfGuard(true, static fn (): array => ['127.0.0.1']), 5);
        foreach (['A.example.invalid', "\u{00B9}a.example.invalid", 'a.example.invalid.'] as $host) {
            $response = $client->get('http://' . $host . ':' . $this->port . '/ä b?q=ş"', 1000);
            $this->assertSame('internal', $response['body'], $host . ': ' . $response['error']);
        }
        $this->assertSame([
            'a.example.invalid:' . $this->port . '/%C3%A4%20b?q=%C5%9F%22',
            '1a.example.invalid:' . $this->port . '/%C3%A4%20b?q=%C5%9F%22',
            'a.example.invalid:' . $this->port . '/%C3%A4%20b?q=%C5%9F%22',
        ], $this->visits());
    }

    private function testRedirectsAreChecked(): void
    {
        $guard = new SsrfGuard(true, static fn (string $host): array => $host === 'gone.example' ? [] : ['127.0.0.1']);
        $client = new SafeHttpClient($guard, 5);
        $base = 'http://site.example:' . $this->port;

        $this->assertSame('internal', $client->get($base . '/to?/page', 1000)['body']);
        $this->visits();
        foreach (['http://gone.example/', 'file:///etc/hosts', 'gopher://site.example/'] as $target) {
            $error = (string) $client->get($base . '/to?' . rawurlencode($target), 1000)['error'];
            $this->assertTrue(str_starts_with($error, 'SSRF_BLOCK_REDIRECT'), $target . ': ' . $error);
        }
        $this->assertSame(3, count($this->visits()), 'Only the redirecting page itself may be requested.');
        $this->assertSame('Too many redirects.', $client->get($base . '/to?/to?/to?/to?/to?/to?/to?/x', 1000)['error']);
    }

    private function testSizeLimits(): void
    {
        $client = new SafeHttpClient(new SsrfGuard(true), 5);
        $base = 'http://127.0.0.1:' . $this->port;
        $before = memory_get_peak_usage();
        $response = $client->get($base . '/bomb', 100000);
        $this->assertTrue(!$response['success'] && !$response['retry'] && $response['body'] === '');
        $this->assertTrue(str_starts_with((string) $response['error'], 'RESPONSE_TOO_LARGE'), (string) $response['error']);
        $this->assertTrue(memory_get_peak_usage() - $before < 1500000, 'The answer must be cut off, not collected.');
        $this->assertSame(3000000, strlen($client->get($base . '/bomb', 3000000)['body']));
        $this->assertTrue(str_starts_with((string) $client->get($base . '/headers', 100000)['error'], 'RESPONSE_TOO_LARGE'));
    }

    /** @return array<int, string> Requests since the last call */
    private function visits(): array
    {
        $visits = is_file($this->hits) ? file($this->hits, FILE_IGNORE_NEW_LINES) : [];
        @unlink($this->hits);

        return $visits ?: [];
    }
}
