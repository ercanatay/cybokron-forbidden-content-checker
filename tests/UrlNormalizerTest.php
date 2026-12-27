<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Scan\UrlNormalizer;
use ForbiddenChecker\Support\HostName;
use ForbiddenChecker\Support\Url;

final class UrlNormalizerTest extends TestCase
{
    public function run(): void
    {
        $n = new UrlNormalizer();

        $this->assertSame('https://example.com/', $n->normalizeInput('example.com'));
        $this->assertSame('https://example.com/path/to/page', $n->normalizeInput('https://example.com/path/./to/../to/page'));
        $this->assertSame('https://example.com:8443/', $n->normalizeInput('https://example.com:8443'));
        $this->assertSame('https://example.com/news', $n->resolveUrl('https://example.com/blog/post', '../news'));
        $this->assertSame('https://example.com/blog/', $n->normalizeInput('https://example.com/blog/'), 'Trailing slash should be kept.');
        $this->assertSame('https://example.com/blog/post', $n->resolveUrl('https://example.com/blog/', 'post'));
        $this->assertSame('https://example.com/blog?p=2', $n->resolveUrl('https://example.com/blog', '?p=2'));
        $this->assertSame(null, $n->resolveUrl('https://example.com', 'mailto:info@casino.example'));
        $this->assertSame(null, $n->resolveUrl('https://example.com', 'tel:+900000'));
        $this->assertSame(null, $n->normalizeInput('not a url'));
        $this->assertSame(null, $n->normalizeInput('https://example.com,Label'));
        $this->assertSame('https://müller.example/', $n->normalizeInput('müller.example'));
        $this->assertSame('https://example.com/about', $n->resolveUrl('https://example.com', '/about'));

        $this->testUnicode($n);
        $this->testParts($n);
    }

    /** parse_url() breaks these on macOS, where bytes 80 to 9F count as control characters. */
    private function testUnicode(UrlNormalizer $n): void
    {
        foreach ([
            'şans.example' => 'xn--ans-rza.example',
            'ŞANS.example' => 'xn--ans-rza.example',
            'kaçakığ.example' => null,
            'казино.рф' => 'xn--80aodfsg.xn--p1ai',
            'كازينو.example' => null,
            '例え.テスト' => 'xn--r8jz45g.xn--zckzah',
        ] as $host => $ascii) {
            $url = $n->normalizeInput($host . '/ş ü');
            $lower = mb_strtolower($host, 'UTF-8');
            $this->assertSame('https://' . $lower . '/%C5%9F%20%C3%BC', $url);
            $this->assertSame($url, $n->normalizeInput((string) $url), 'Normalizing twice changes nothing.');
            $this->assertSame('https://' . $lower, $n->baseUrl((string) $url));
            $this->assertSame('https://' . $lower . '/x', $n->resolveUrl((string) $url, 'x'));
            $this->assertSame('http://' . $lower . '/', $n->resolveUrl('http://a.example', '//' . $host));
            $this->assertSame($lower, Url::host((string) $url));
            $canonical = HostName::canonical($lower);
            $this->assertTrue($canonical !== null && preg_match('/^[a-z0-9.-]+$/', $canonical) === 1);
            $this->assertSame($ascii ?? $canonical, $canonical);
        }
        // Every two-byte letter, so every continuation byte.
        for ($code = 0xDF; $code < 0x530; $code++) {
            $letter = mb_chr($code, 'UTF-8');
            if (preg_match('/^\p{Ll}$/u', $letter) === 1) {
                $this->assertSame("https://a$letter.example/", $n->normalizeInput("a$letter.example"), dechex($code));
            }
        }
        $this->assertSame(null, $n->normalizeInput("a\xC5.example"), 'Broken UTF-8 is no host.');
    }

    private function testParts(UrlNormalizer $n): void
    {
        foreach ([
            'HTTP://user:pass@Example.com:80/a?b=c#d' => 'http://example.com/a?b=c',
            'https://example.com:' => 'https://example.com/',
            'https://example.com?q=a/b' => 'https://example.com/?q=a/b',
            'http://[2001:DB8::1]:8080/' => 'http://[2001:db8::1]:8080/',
            'https://example.com:0/' => null,
            'https://example.com:65536/' => null,
            'https://example.com:80a/' => null,
            'https://example.com\\@evil.example/' => 'https://evil.example/',
            'https://' => null,
            'ftp://example.com/' => null,
            'https://%31.example/' => null,
        ] as $input => $expected) {
            $this->assertSame($expected, $n->normalizeInput($input), $input);
        }
    }
}
