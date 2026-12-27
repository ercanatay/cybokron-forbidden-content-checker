<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

use Closure;

/**
 * The only way to request a scanned site or a webhook. Every hop is checked by the SSRF guard and the domain
 * policy, and connects to exactly the address that was checked.
 */
final class SafeHttpClient
{
    private const MAX_REDIRECTS = 5;
    private const MAX_HEADER_BYTES = 65536;

    /**
     * @param Closure(string): bool|null $isHostAllowed Domain policy, asked with the canonical host
     */
    public function __construct(
        private readonly SsrfGuard $ssrfGuard,
        private readonly int $timeout,
        private readonly ?Closure $isHostAllowed = null
    ) {
    }

    /**
     * GET with redirects. "success" means that an HTTP answer below 500 arrived completely;
     * "retry" tells whether another attempt can change the outcome.
     *
     * @param int $maxBytes Limit of the decoded body
     * @return array{success: bool, retry: bool, status_code: int, content_type: string|null, body: string, error: string|null}
     */
    public function get(string $url, int $maxBytes, string $userAgent = 'CybokronForbiddenContentChecker/3.0'): array
    {
        for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
            try {
                $target = $this->ssrfGuard->validateAndResolve($url);
            } catch (\RuntimeException $e) {
                return $this->failure(($hop === 0 ? 'SSRF_BLOCK: ' : 'SSRF_BLOCK_REDIRECT: ') . $e->getMessage(), false);
            }

            if ($this->isHostAllowed !== null && !($this->isHostAllowed)($target['host'])) {
                return $this->failure('POLICY_BLOCK: ' . $target['host'] . ' is not allowed by the domain policy.', false);
            }

            [$response, $location] = $this->request($target, $maxBytes, $userAgent);
            if ($location === '') {
                return $response;
            }
            $url = $location;
        }

        return $this->failure('Too many redirects.', false);
    }

    /**
     * POST without redirects: data and signature are meant for the given address only. "success" is
     * a 2xx answer. Its content is not read into memory and not returned.
     *
     * @param array<int, string> $headers
     * @return array{success: bool, retry: bool, status_code: int, content_type: string|null, body: string, error: string|null}
     */
    public function post(string $url, string $body, array $headers, string $userAgent = 'CybokronForbiddenContentChecker/3.0'): array
    {
        try {
            $target = $this->ssrfGuard->validateAndResolve($url);
        } catch (\RuntimeException $e) {
            return $this->failure('SSRF_BLOCK: ' . $e->getMessage(), false);
        }

        [$response, $location] = $this->request($target, 0, $userAgent, [
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_HTTPHEADER => [...$headers, 'Expect:'],
            CURLOPT_WRITEFUNCTION => static fn ($ch, string $chunk): int => strlen($chunk),
        ]);
        if ($location !== '') {
            return $this->failure('Redirects are not followed.', false);
        }

        $status = $response['status_code'];
        if ($response['success'] && ($status < 200 || $status > 299)) {
            return $this->failure('HTTP_' . $status, in_array($status, [408, 429], true), $status);
        }

        return $response;
    }

    /**
     * @param array{url: string, host: string, port: int, ip: string} $target
     * @param array<int, mixed> $options More cURL options
     * @return array{0: array<string, mixed>, 1: string} Response and the address it redirects to
     */
    private function request(array $target, int $maxBytes, string $userAgent, array $options = []): array
    {
        $body = '';
        $headerBytes = 0;
        $tooLarge = false;
        $ip = str_contains($target['ip'], ':') ? '[' . $target['ip'] . ']' : $target['ip'];

        $ch = curl_init();
        curl_setopt_array($ch, $options + [
            CURLOPT_URL => $target['url'],
            CURLOPT_FOLLOWLOCATION => false, // Followed by get(), so every hop passes the guard
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            // Whatever host cURL reads from the URL, it connects to the checked address.
            CURLOPT_CONNECT_TO => ['::' . $ip . ':' . $target['port']],
            CURLOPT_PROXY => '', // A proxy from the environment would resolve the name again
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_CONNECTTIMEOUT => min(8, $this->timeout),
            CURLOPT_USERAGENT => $userAgent,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_ENCODING => '',
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$headerBytes, &$tooLarge): int {
                $headerBytes += strlen($line);
                $tooLarge = $tooLarge || $headerBytes > self::MAX_HEADER_BYTES;

                return $tooLarge ? 0 : strlen($line);
            },
            // Called with decoded data, so a small compressed answer cannot fill the memory.
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$body, &$tooLarge, $maxBytes): int {
                $tooLarge = $tooLarge || strlen($body) + strlen($chunk) > $maxBytes;
                if ($tooLarge) {
                    return 0;
                }
                $body .= $chunk;

                return strlen($chunk);
            },
        ]);

        curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $contentType = curl_getinfo($ch, CURLINFO_CONTENT_TYPE) ?: null;
        $location = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
        $connectedTo = (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP);
        $errno = curl_errno($ch);
        $error = curl_error($ch);
        curl_close($ch);

        if ($connectedTo !== '' && @inet_pton($connectedTo) !== inet_pton($target['ip'])) {
            return [$this->failure('SSRF_BLOCK: Connected to an unchecked address.', false), ''];
        }

        if ($tooLarge) {
            return [$this->failure('RESPONSE_TOO_LARGE: more than ' . $maxBytes . ' bytes', false, $status, $contentType), ''];
        }

        if ($errno !== 0) {
            return [$this->failure('CURL_' . $errno . ': ' . $error, true, $status, $contentType), ''];
        }

        if ($status >= 300 && $status < 400 && $location !== '') {
            return [[], $location];
        }

        if ($status === 0 || $status >= 500) {
            return [$this->failure('HTTP_' . $status, true, $status, $contentType), ''];
        }

        return [[
            'success' => true,
            'retry' => false,
            'status_code' => $status,
            'content_type' => $contentType,
            'body' => $body,
            'error' => null,
        ], ''];
    }

    /**
     * @return array{success: bool, retry: bool, status_code: int, content_type: string|null, body: string, error: string|null}
     */
    private function failure(string $error, bool $retry, int $status = 0, ?string $contentType = null): array
    {
        return [
            'success' => false,
            'retry' => $retry,
            'status_code' => $status,
            'content_type' => $contentType,
            'body' => '',
            'error' => $error,
        ];
    }
}
