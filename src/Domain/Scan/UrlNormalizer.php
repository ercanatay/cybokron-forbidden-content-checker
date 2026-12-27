<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Scan;

use ForbiddenChecker\Support\Url;

final class UrlNormalizer
{
    public function normalizeInput(string $input): ?string
    {
        $candidate = trim($input);
        if ($candidate === '') {
            return null;
        }

        // Only a missing scheme is added; ftp://example.com would become a site called "ftp".
        if (preg_match('~^[a-z][a-z0-9+.-]*://~i', $candidate) !== 1) {
            $candidate = 'https://' . $candidate;
        }

        $parts = Url::split($candidate);
        $origin = $parts === null ? null : $this->origin($parts);
        if ($origin === null) {
            return null;
        }

        return $origin . $this->normalizePath($parts['path']) . ($parts['query'] === '?' ? '' : $parts['query']);
    }

    public function baseUrl(string $url): ?string
    {
        $parts = Url::split($url);

        return $parts === null ? null : $this->origin($parts);
    }

    public function resolveUrl(string $baseUrl, string $link): ?string
    {
        $link = trim($link);
        if ($link === '' || str_starts_with($link, '#') || str_starts_with(strtolower($link), 'javascript:')) {
            return null;
        }

        if (preg_match('~^https?://~i', $link)) {
            return $this->normalizeInput($link);
        }

        $base = Url::split($baseUrl);
        if (str_starts_with($link, '//')) {
            return $this->normalizeInput(($base['scheme'] ?? 'https') . ':' . $link);
        }

        // mailto:, tel:, data: and other non-HTTP schemes are not pages.
        if (preg_match('~^[a-z][a-z0-9+.-]*:~i', $link) === 1) {
            return null;
        }

        $origin = $base === null ? null : $this->origin($base);
        if ($origin === null) {
            return null;
        }

        $basePath = $base['path'] === '' ? '/' : $base['path'];

        if ($link[0] === '/') {
            return $this->normalizeInput($origin . $link);
        }

        if ($link[0] === '?') {
            return $this->normalizeInput($origin . $basePath . $link);
        }

        $dir = substr($basePath, 0, (int) strrpos($basePath, '/'));

        return $this->normalizeInput($origin . '/' . ltrim($dir . '/' . $link, '/'));
    }

    /**
     * Unicode names stay readable; HostName::canonical() translates them where they are compared or used.
     *
     * @param array{scheme: string, host: string, port: int|null} $parts
     */
    private function origin(array $parts): ?string
    {
        // Fails for invalid UTF-8 as well, which mb_strtolower() would replace by "?".
        if (preg_match('/^(?:\[[0-9a-f:.]+\]|[\p{L}\p{N}\p{M}._-]+)$/iuD', $parts['host']) !== 1) {
            return null;
        }

        return $parts['scheme'] . '://' . mb_strtolower($parts['host'], 'UTF-8') . ($parts['port'] === null ? '' : ':' . $parts['port']);
    }

    private function normalizePath(string $path): string
    {
        $path = $path === '' ? '/' : $path;
        $segments = explode('/', $path);
        $stack = [];
        foreach ($segments as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                array_pop($stack);
                continue;
            }
            $stack[] = rawurlencode(rawurldecode($segment));
        }

        // Keep a trailing slash: it is part of the URL and decides how relative links resolve.
        return '/' . implode('/', $stack) . ($stack !== [] && str_ends_with($path, '/') ? '/' : '');
    }
}
