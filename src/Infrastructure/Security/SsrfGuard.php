<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

use Closure;
use ForbiddenChecker\Support\HostName;

final class SsrfGuard
{
    private const CACHE_SECONDS = 60;

    /** @var array<string, array{0: array<int, string>, 1: int}> Addresses and expiry per host */
    private array $resolved = [];

    /**
     * @param Closure(string): array<int, string>|null $resolver Replaces DNS in tests
     */
    public function __construct(
        private readonly bool $allowPrivateNetwork = false,
        private readonly ?Closure $resolver = null
    ) {
    }

    /**
     * Checks a URL and returns what to request: the URL in canonical spelling and the address to
     * connect to. The connection must go to this address, or the check is worth nothing.
     *
     * @return array{url: string, host: string, port: int, ip: string}
     */
    public function validateAndResolve(string $url): array
    {
        // Not parse_url(): it replaces bytes of some UTF-8 letters with "_".
        if (preg_match('~^(https?)://([^/?#]*)([^?#]*)(\?[^#]*)?~i', $url, $parts) !== 1) {
            throw new \RuntimeException('Only HTTP(S) URLs are allowed.');
        }
        $scheme = strtolower($parts[1]);
        $authority = substr($parts[2], (int) strrpos('@' . $parts[2], '@')); // without user:password@
        $port = $scheme === 'https' ? 443 : 80;
        if (preg_match('/^(.*):(\d{0,5})$/sD', $authority, $match) === 1) {
            [, $authority] = $match;
            $port = (int) ($match[2] === '' ? $port : $match[2]);
        }

        $host = HostName::canonical($authority);
        if ($host === null || $port < 1 || $port > 65535) {
            throw new \RuntimeException('Invalid URL host.');
        }

        $addresses = $this->addresses($host);
        if ($addresses === []) {
            throw new \RuntimeException('Unable to resolve host IP.');
        }

        // Every record counts, not only the one that is used: a mixed answer is not a public site.
        if (!$this->allowPrivateNetwork) {
            foreach ($addresses as $address) {
                if (!self::isPublicIp($address)) {
                    throw new \RuntimeException('Resolved IP is private or reserved.');
                }
            }
        }

        $target = $scheme . '://' . (str_contains($host, ':') ? '[' . $host . ']' : $host)
            . ($port === ($scheme === 'https' ? 443 : 80) ? '' : ':' . $port)
            . $this->encode(($parts[3] === '' ? '/' : $parts[3]) . ($parts[4] ?? ''));

        return ['url' => $target, 'host' => $host, 'port' => $port, 'ip' => $addresses[0]];
    }

    public static function isPublicIp(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 16) {
            // IPv4 inside IPv6 (mapped addresses, NAT64) is as public as the IPv4 address.
            foreach (["\0\0\0\0\0\0\0\0\0\0\xFF\xFF", "\x00\x64\xFF\x9B\0\0\0\0\0\0\0\0"] as $prefix) {
                if (str_starts_with($packed, $prefix)) {
                    return self::isPublicIp((string) inet_ntop(substr($packed, 12)));
                }
            }

            // Global unicast is 2000::/3; the flag below removes the special ranges in it.
            if ((ord($packed[0]) & 0xE0) !== 0x20) {
                return false;
            }
        } elseif (ord($packed[0]) >= 224 || str_starts_with($packed, "\xC0\x58\x63")) {
            return false; // multicast, reserved and the 6to4 relay anycast 192.88.99.0/24
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) !== false;
    }

    /**
     * @return array<int, string> IPv4 first
     */
    private function addresses(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [$host];
        }

        if ($this->resolver !== null) {
            return ($this->resolver)($host);
        }

        [$addresses, $expires] = $this->resolved[$host] ?? [[], 0];
        if ($expires > time()) {
            return $addresses;
        }

        $addresses = @gethostbynamel($host) ?: [];
        if ($addresses === [] || !$this->allowPrivateNetwork) {
            $addresses = array_merge($addresses, array_column(@dns_get_record($host, DNS_AAAA) ?: [], 'ipv6'));
        }

        if (count($this->resolved) >= 1000) {
            $this->resolved = [];
        }
        if ($addresses !== []) {
            $this->resolved[$host] = [$addresses, time() + self::CACHE_SECONDS];
        }

        return $addresses;
    }

    /** Percent-encodes what does not belong into a request line; existing escapes are kept. */
    private function encode(string $part): string
    {
        return (string) preg_replace_callback(
            '/[^\x21-\x7E]|["<>\\\\^`{|}]/',
            static fn (array $match): string => rawurlencode($match[0]),
            $part
        );
    }
}
