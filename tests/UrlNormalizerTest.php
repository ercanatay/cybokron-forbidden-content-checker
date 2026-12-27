<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Domain\Scan\UrlNormalizer;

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
    }
}
