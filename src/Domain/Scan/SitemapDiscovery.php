<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Security\SafeHttpClient;
use ForbiddenChecker\Support\Url;

final class SitemapDiscovery
{
    private const MAX_URLS = 500;
    private const MAX_DEPTH = 2;
    private const MAX_SECONDS = 45;

    private int $requestsLeft = 0;
    private float $deadline = 0.0;
    private string $site = '';

    public function __construct(
        private readonly SafeHttpClient $httpClient,
        private readonly UrlNormalizer $urlNormalizer,
        private readonly Logger $logger,
        private readonly int $maxBytes = 10 * 1024 * 1024,
        private readonly int $maxRequests = 50
    ) {
    }

    /**
     * Discover URLs from a domain's sitemap.xml.
     *
     * @return array{urls: array<int, string>, errors: array<int, string>}
     */
    public function discover(string $domain): array
    {
        $baseUrl = $this->urlNormalizer->baseUrl(
            $this->urlNormalizer->normalizeInput($domain) ?? $domain
        );

        if ($baseUrl === null) {
            return ['urls' => [], 'errors' => ['Invalid domain or URL.']];
        }

        $sitemapUrl = rtrim($baseUrl, '/') . '/sitemap.xml';
        $urls = [];
        $errors = [];
        $this->requestsLeft = $this->maxRequests;
        $this->deadline = microtime(true) + self::MAX_SECONDS;
        $this->site = Url::host($baseUrl);

        $this->crawlSitemap($sitemapUrl, $urls, $errors, 0);

        $urls = array_values(array_unique($urls));
        if (count($urls) > self::MAX_URLS) {
            $urls = array_slice($urls, 0, self::MAX_URLS);
        }

        return ['urls' => $urls, 'errors' => array_values($errors)];
    }

    /**
     * @param array<int, string> $urls
     * @param array<int|string, string> $errors
     */
    private function crawlSitemap(string $url, array &$urls, array &$errors, int $depth): void
    {
        $this->requestsLeft--;
        $response = $this->fetchUrl($url);
        if ($response === null) {
            $errors[] = 'Failed to fetch: ' . $url;
            return;
        }

        libxml_use_internal_errors(true);
        $xml = @simplexml_load_string($response);
        libxml_clear_errors();
        libxml_use_internal_errors(false);

        if ($xml === false) {
            $errors[] = 'Invalid XML in: ' . $url;
            return;
        }

        // Register namespaces for sitemap protocol
        $namespaces = $xml->getNamespaces(true);
        $ns = $namespaces[''] ?? 'http://www.sitemaps.org/schemas/sitemap/0.9';

        $xml->registerXPathNamespace('sm', $ns);

        // Check for sitemap index (contains other sitemaps)
        $sitemaps = $xml->xpath('//sm:sitemap/sm:loc');
        if ($sitemaps !== false && count($sitemaps) > 0) {
            foreach ($sitemaps as $loc) {
                $childUrl = trim((string) $loc);
                if (count($urls) >= self::MAX_URLS || $depth >= self::MAX_DEPTH) {
                    return;
                }
                if ($this->requestsLeft <= 0 || microtime(true) >= $this->deadline) {
                    $errors['limit'] = 'Not all sitemaps were read: the limit of ' . $this->maxRequests . ' requests or ' . self::MAX_SECONDS . ' seconds was reached.';
                    return;
                }
                // The index decides where requests go, so it may only name its own site.
                if (!DomainPolicy::isSameSite(Url::host($childUrl), $this->site, true)) {
                    $errors['site'] = 'Sitemaps on other sites were skipped.';
                    continue;
                }
                $this->crawlSitemap($childUrl, $urls, $errors, $depth + 1);
            }
            return;
        }

        // Parse URL entries
        $entries = $xml->xpath('//sm:url/sm:loc');
        if ($entries === false) {
            return;
        }

        foreach ($entries as $loc) {
            $pageUrl = trim((string) $loc);
            // Not FILTER_VALIDATE_URL: it refuses every address with a letter like "ş".
            if (preg_match('~^https?://~i', $pageUrl) === 1 && $this->urlNormalizer->normalizeInput($pageUrl) !== null) {
                $urls[] = $pageUrl;
            }
            if (count($urls) >= self::MAX_URLS) {
                return;
            }
        }
    }

    private function fetchUrl(string $url): ?string
    {
        // WordPress core redirects /sitemap.xml to /wp-sitemap.xml; the client follows and checks.
        $response = $this->httpClient->get($url, $this->maxBytes, 'CybokronForbiddenContentChecker/3.2 SitemapDiscovery');
        if ($response['error'] !== null) {
            $this->logger->warning('Sitemap could not be read.', ['url' => $url, 'error' => $response['error']]);
        }

        return $response['success'] && $response['status_code'] >= 200 && $response['status_code'] < 300 ? $response['body'] : null;
    }
}
