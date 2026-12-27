<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

use ForbiddenChecker\Infrastructure\Security\SafeHttpClient;
use ForbiddenChecker\Support\Utils;
use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;

final class Scanner
{
    /** Decoded JSON needs a multiple of its size in memory; a page of search results is small. */
    private const MAX_REST_BYTES = 1024 * 1024;
    /** Titles and links come from the scanned site and are stored. */
    private const MAX_TITLE_LENGTH = 1000;
    private const MAX_URL_LENGTH = 4000;
    private const REGEX_ERROR = 'regex_runtime_error';

    private ?Closure $heartbeat = null;
    /** Whether a regular expression gave up on a text since it was last reset */
    private bool $regexFailed = false;

    public function __construct(
        private readonly UrlNormalizer $urlNormalizer,
        private readonly ResultScorer $resultScorer,
        private readonly SuppressionService $suppressionService,
        private readonly SafeHttpClient $httpClient,
        private readonly int $maxRetries,
        private readonly int $maxPages,
        private readonly int $maxResultsPerKeyword,
        private readonly int $maxResponseBytes = 5 * 1024 * 1024
    ) {
    }

    public function clearRuntimeCaches(): void
    {
        $this->suppressionService->clearCache();
    }

    /**
     * @param array<int, string> $keywords
     * @param array<string, mixed> $options
     * @param Closure(): void|null $heartbeat Called before every fetch attempt so long scans can report liveness
     * @return array<string, mixed>
     */
    public function scanTarget(string $target, array $keywords, array $options = [], ?Closure $heartbeat = null): array
    {
        $this->heartbeat = $heartbeat;
        $normalized = $this->urlNormalizer->normalizeInput($target);
        if ($normalized === null) {
            return [
                'status' => 'failed',
                'target' => $target,
                'base_url' => null,
                'matches' => [],
                'errors' => [['code' => 'invalid_target', 'message' => 'Invalid target URL or domain.']],
                'fetch_details' => [],
            ];
        }

        $baseUrl = $this->urlNormalizer->baseUrl($normalized);
        if ($baseUrl === null) {
            return [
                'status' => 'failed',
                'target' => $target,
                'base_url' => null,
                'matches' => [],
                'errors' => [['code' => 'invalid_base_url', 'message' => 'Unable to determine base URL.']],
                'fetch_details' => [],
            ];
        }

        $regexMode = (($options['keyword_mode'] ?? 'exact') === 'regex');
        $exactMatch = (bool) ($options['exact_match'] ?? false);
        $maxPages = max(1, (int) ($options['max_pages'] ?? $this->maxPages));
        $maxResults = max(1, (int) ($options['max_results_per_keyword'] ?? $this->maxResultsPerKeyword));

        // A target with a path (e.g. from sitemap discovery) names a page to check itself.
        $isPage = $normalized !== $baseUrl . '/';

        $allMatches = [];
        $allErrors = [];
        $fetchDetails = [];

        foreach ($keywords as $keyword) {
            $keyword = trim($keyword);
            if ($keyword === '') {
                continue;
            }

            $this->regexFailed = false;
            $keywordMatches = $isPage
                ? $this->scanGeneric($normalized, $keyword, $regexMode, $exactMatch, $maxResults, $fetchDetails, $allErrors)
                : [];
            $searchUrl = $baseUrl . '/?s=' . rawurlencode($keyword);
            $wpResults = $this->crawlSearchPages($searchUrl, $baseUrl, $keyword, $regexMode, $exactMatch, $maxPages, $maxResults, 'wordpress_search', $fetchDetails, $allErrors);
            $keywordMatches = array_merge($keywordMatches, $wpResults);

            if (count($keywordMatches) === 0) {
                $restUrl = $baseUrl . '/wp-json/wp/v2/search?search=' . rawurlencode($keyword) . '&per_page=' . $maxResults;
                $restMatches = $this->scanWpRest($restUrl, $keyword, $regexMode, $exactMatch, $maxResults, $fetchDetails, $allErrors);
                $keywordMatches = array_merge($keywordMatches, $restMatches);
            }

            if (count($keywordMatches) === 0 && !$isPage) {
                $homeFallback = $this->scanGeneric($baseUrl, $keyword, $regexMode, $exactMatch, $maxResults, $fetchDetails, $allErrors);
                $keywordMatches = array_merge($keywordMatches, $homeFallback);
            }

            if ($this->regexFailed) {
                $allErrors[] = ['code' => self::REGEX_ERROR, 'message' => 'The regular expression is too complex for a text of this site, so matches may be missing: ' . $keyword];
            }

            $unique = [];
            foreach ($keywordMatches as $match) {
                $signature = strtolower((string) $match['url']) . '|' . strtolower($keyword);
                $unique[$signature] ??= $match;
            }
            $allMatches += array_slice($unique, 0, $maxResults, true);
        }

        $matches = array_values($allMatches);
        foreach ($matches as &$match) {
            $match['suppressed'] = $this->suppressionService->isSuppressed((string) $match['title'], (string) $match['url'], (string) parse_url($baseUrl, PHP_URL_HOST));
            $match['title'] = mb_substr((string) $match['title'], 0, self::MAX_TITLE_LENGTH, 'UTF-8');
            $match['url'] = mb_substr((string) $match['url'], 0, self::MAX_URL_LENGTH, 'UTF-8');
        }
        unset($match);

        $effectiveMatches = array_values(array_filter($matches, static fn (array $m): bool => !$m['suppressed']));

        $status = 'completed';
        // A regex error says nothing about the site, which has answered.
        $onlyRegexErrors = array_unique(array_column($allErrors, 'code')) === [self::REGEX_ERROR];
        if (count($allErrors) > 0 && (count($effectiveMatches) > 0 || $onlyRegexErrors)) {
            $status = 'partial';
        } elseif (count($allErrors) > 0 && count($effectiveMatches) === 0) {
            $status = 'failed';
        }

        return [
            'status' => $status,
            'target' => $target,
            'base_url' => $baseUrl,
            'matches' => $effectiveMatches,
            'suppressed_matches' => array_values(array_filter($matches, static fn (array $m): bool => $m['suppressed'])),
            'errors' => $allErrors,
            'fetch_details' => $fetchDetails,
        ];
    }

    /**
     * @param array<int, array<string, mixed>> $fetchDetails
     * @param array<int, array<string, string>> $allErrors
     * @return array<int, array<string, mixed>>
     */
    private function crawlSearchPages(
        string $searchUrl,
        string $baseUrl,
        string $keyword,
        bool $regexMode,
        bool $exactMatch,
        int $maxPages,
        int $maxResults,
        string $source,
        array &$fetchDetails,
        array &$allErrors
    ): array {
        $results = [];
        $visited = [];
        $nextUrl = $searchUrl;
        $pageCount = 0;

        while ($nextUrl !== null && $pageCount < $maxPages) {
            if (isset($visited[$nextUrl])) {
                break;
            }
            $visited[$nextUrl] = true;

            $response = $this->fetchWithRetry($nextUrl);
            $fetchDetails[] = [
                'url' => $nextUrl,
                'status' => $response['status_code'],
                'content_type' => $response['content_type'],
                'error' => $response['error'],
            ];

            if (!$response['success']) {
                $allErrors[] = ['code' => 'fetch_failed', 'message' => 'Fetch failed for: ' . $nextUrl . ' (' . ($response['error'] ?? 'unknown') . ')'];
                break;
            }

            if (!$this->isHtmlContentType((string) $response['content_type'])) {
                $allErrors[] = ['code' => 'invalid_content_type', 'message' => 'Expected HTML content type for: ' . $nextUrl];
                break;
            }

            $html = (string) $response['body'];
            $parsed = $this->parseHtmlForKeyword($html, $baseUrl, $keyword, $regexMode, $exactMatch, $maxResults, $source);
            $results = array_merge($results, $parsed);
            if (count($results) >= $maxResults) {
                return array_slice($results, 0, $maxResults);
            }

            $nextUrl = $this->extractNextPageUrl($html, $baseUrl);
            $pageCount++;
        }

        return array_slice($results, 0, $maxResults);
    }

    /**
     * @param array<int, array<string, mixed>> $fetchDetails
     * @param array<int, array<string, string>> $allErrors
     * @return array<int, array<string, mixed>>
     */
    private function scanWpRest(
        string $url,
        string $keyword,
        bool $regexMode,
        bool $exactMatch,
        int $maxResults,
        array &$fetchDetails,
        array &$allErrors
    ): array {
        $response = $this->fetchWithRetry($url, min(self::MAX_REST_BYTES, $this->maxResponseBytes));
        $fetchDetails[] = [
            'url' => $url,
            'status' => $response['status_code'],
            'content_type' => $response['content_type'],
            'error' => $response['error'],
        ];

        if (!$response['success']) {
            return [];
        }

        if (!str_contains((string) $response['content_type'], 'application/json')) {
            return [];
        }

        $decoded = json_decode((string) $response['body'], true);
        if (!is_array($decoded)) {
            $allErrors[] = ['code' => 'invalid_json', 'message' => 'Invalid JSON from WordPress REST endpoint.'];
            return [];
        }

        $matches = [];
        // Optimization: Prepare keyword once outside loop
        $preparedKeyword = $this->prepareKeyword($keyword, $regexMode);

        foreach ($decoded as $item) {
            if (!is_array($item)) {
                continue;
            }
            // REST titles are rendered HTML.
            $title = Utils::normalizeWhitespace(html_entity_decode((string) ($item['title'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
            $link = trim((string) ($item['url'] ?? ''));
            if ($title === '' || $link === '') {
                continue;
            }
            if (!$this->matchKeyword($title, $preparedKeyword, $regexMode, $exactMatch)) {
                continue;
            }

            $matches[] = [
                'keyword' => $keyword,
                'title' => $title,
                'url' => $link,
                'source' => 'wordpress_rest',
                'severity' => $this->resultScorer->score($keyword, $title, $link, $regexMode),
            ];

            if (count($matches) >= $maxResults) {
                break;
            }
        }

        return $matches;
    }

    /**
     * @param array<int, array<string, mixed>> $fetchDetails
     * @param array<int, array<string, string>> $allErrors
     * @return array<int, array<string, mixed>>
     */
    private function scanGeneric(
        string $url,
        string $keyword,
        bool $regexMode,
        bool $exactMatch,
        int $maxResults,
        array &$fetchDetails,
        array &$allErrors
    ): array {
        $response = $this->fetchWithRetry($url);
        $fetchDetails[] = [
            'url' => $url,
            'status' => $response['status_code'],
            'content_type' => $response['content_type'],
            'error' => $response['error'],
        ];

        // A blocked (403/429) or missing page must not be reported as clean.
        if (!$response['success'] || (int) $response['status_code'] >= 400) {
            $allErrors[] = ['code' => 'fetch_failed', 'message' => 'Fetch failed for: ' . $url . ' (' . ($response['error'] ?? 'HTTP_' . $response['status_code']) . ')'];
            return [];
        }

        if (!$this->isHtmlContentType((string) $response['content_type'])) {
            $allErrors[] = ['code' => 'invalid_content_type', 'message' => 'Fallback scan received non-HTML content.'];
            return [];
        }

        return $this->parseHtmlForKeyword((string) $response['body'], $url, $keyword, $regexMode, $exactMatch, $maxResults, 'generic_html');
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function parseHtmlForKeyword(
        string $html,
        string $baseUrl,
        string $keyword,
        bool $regexMode,
        bool $exactMatch,
        int $maxResults,
        string $source
    ): array {
        libxml_use_internal_errors(true);
        $dom = new DOMDocument();
        $loaded = $dom->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NOWARNING | LIBXML_NOERROR);
        libxml_clear_errors();
        libxml_use_internal_errors(false);

        if (!$loaded) {
            return [];
        }

        $xpath = new DOMXPath($dom);
        $results = [];

        // Optimization: Prepare keyword once outside loop
        $preparedKeyword = $this->prepareKeyword($keyword, $regexMode);

        $query = "//a[normalize-space(string(.)) != '']";
        // XPath 1.0 has no Unicode case mapping, so only plain ASCII words can be pre-filtered.
        if (!$regexMode && !$exactMatch && preg_match('/^[\x21-\x7E]+$/', $preparedKeyword) === 1) {
            $query = sprintf(
                "//a[contains(translate(string(.), 'ABCDEFGHIJKLMNOPQRSTUVWXYZİı', 'abcdefghijklmnopqrstuvwxyzii'), %s)]",
                $this->xpathLiteral($preparedKeyword)
            );
        }

        $nodes = $xpath->query($query);
        if ($nodes === false) {
            return [];
        }

        $seen = [];
        foreach ($nodes as $node) {
            if (!$node instanceof DOMElement) {
                continue;
            }

            $title = Utils::normalizeWhitespace($node->textContent);
            $href = trim($node->getAttribute('href'));

            if ($title === '' || $href === '') {
                continue;
            }

            $resolved = $this->urlNormalizer->resolveUrl($baseUrl, $href);
            if ($resolved === null) {
                continue;
            }

            if (!$this->matchKeyword($title, $preparedKeyword, $regexMode, $exactMatch)) {
                continue;
            }

            if (isset($seen[$resolved])) {
                continue;
            }
            $seen[$resolved] = true;

            $results[] = [
                'keyword' => $keyword,
                'title' => $title,
                'url' => $resolved,
                'source' => $source,
                'severity' => $this->resultScorer->score($keyword, $title, $resolved, $regexMode),
            ];

            if (count($results) >= $maxResults) {
                break;
            }
        }

        return $results;
    }

    private function extractNextPageUrl(string $html, string $baseUrl): ?string
    {
        libxml_use_internal_errors(true);
        $dom = new DOMDocument();
        $loaded = $dom->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NOWARNING | LIBXML_NOERROR);
        libxml_clear_errors();
        libxml_use_internal_errors(false);

        if (!$loaded) {
            return null;
        }

        $xpath = new DOMXPath($dom);
        $candidates = [
            "//a[@rel='next']/@href",
            "//a[contains(concat(' ', normalize-space(@class), ' '), ' next ')]/@href",
            "//link[@rel='next']/@href",
        ];

        foreach ($candidates as $query) {
            $nodes = $xpath->query($query);
            if ($nodes === false || $nodes->length === 0) {
                continue;
            }
            $value = trim((string) $nodes->item(0)->nodeValue);
            if ($value === '') {
                continue;
            }
            $resolved = $this->urlNormalizer->resolveUrl($baseUrl, $value);
            // The next page of a site is on that site. Anything else would let it choose what is scanned.
            if ($resolved !== null && DomainPolicy::isSameSite((string) parse_url($resolved, PHP_URL_HOST), (string) parse_url($baseUrl, PHP_URL_HOST))) {
                return $resolved;
            }
        }

        return null;
    }

    /**
     * @return array{success: bool, retry: bool, status_code: int, content_type: string|null, body: string, error: string|null}
     */
    private function fetchWithRetry(string $url, ?int $maxBytes = null): array
    {
        for ($attempt = 1; ; $attempt++) {
            if ($this->heartbeat !== null) {
                ($this->heartbeat)();
            }

            $response = $this->httpClient->get($url, $maxBytes ?? $this->maxResponseBytes);
            if ($response['success'] || !$response['retry'] || $attempt > $this->maxRetries) {
                return $response;
            }

            usleep(((int) pow(2, $attempt) * 150 + random_int(0, 120)) * 1000);
        }
    }

    private function isHtmlContentType(string $contentType): bool
    {
        $ct = strtolower($contentType);
        if ($ct === '') {
            return true;
        }

        return str_contains($ct, 'text/html') || str_contains($ct, 'application/xhtml+xml');
    }

    private function prepareKeyword(string $keyword, bool $regexMode): string
    {
        if ($regexMode) {
            return Utils::regex($keyword);
        }

        return Utils::foldCase(Utils::normalizeWhitespace($keyword));
    }

    private function matchKeyword(string $text, string $preparedKeyword, bool $regexMode, bool $exactMatch): bool
    {
        if ($regexMode) {
            $result = @preg_match($preparedKeyword, $text);
            // false: a limit of PCRE was reached. That is not the same as "no match".
            $this->regexFailed = $this->regexFailed || $result === false;

            return $result === 1;
        }

        if ($exactMatch) {
            return Utils::foldCase($text) === $preparedKeyword;
        }

        return str_contains(Utils::foldCase($text), $preparedKeyword);
    }

    private function xpathLiteral(string $value): string
    {
        if (!str_contains($value, "'")) {
            return "'" . $value . "'";
        }

        if (!str_contains($value, '"')) {
            return '"' . $value . '"';
        }

        $parts = explode("'", $value);
        $quoted = array_map(static fn (string $part): string => "'" . $part . "'", $parts);
        return 'concat(' . implode(", \"'\", ", $quoted) . ')';
    }
}
