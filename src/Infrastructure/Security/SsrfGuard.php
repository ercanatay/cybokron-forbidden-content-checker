<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

use Closure;
use ForbiddenChecker\Support\HostName;
use ForbiddenChecker\Support\Url;

final class SsrfGuard
{
    private const CACHE_SECONDS = 60;

    /** @var array<string, array{0: array<int, string>, 1: int}> Addresses and expiry per host */
    private array $resolved = [];

    /**
     * @param Closure(string): array<int, string>|null $resolver Replaces DNS in tests
     * @param array<int, int>|null $allowedPorts null: every port
     * @param array<int, string> $internalHosts Canonical hosts that may have a private address
     * @param bool $requireHttps Plain HTTP only where private addresses are allowed
     */
    public function __construct(
        private readonly bool $allowPrivateNetwork = false,
        private readonly ?Closure $resolver = null,
        private readonly ?array $allowedPorts = null,
        private readonly array $internalHosts = [],
        private readonly bool $requireHttps = false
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
        if (preg_match('~^https?://~i', $url) !== 1) {
            throw new \RuntimeException('Only HTTP(S) URLs are allowed.');
        }
        $parts = Url::split($url);
        $host = $parts === null ? null : HostName::canonical($parts['host']);
        if ($host === null) {
            throw new \RuntimeException('Invalid URL host.');
        }
        $mayBePrivate = $this->allowPrivateNetwork || in_array($host, $this->internalHosts, true);
        if ($this->requireHttps && !$mayBePrivate && $parts['scheme'] !== 'https') {
            throw new \RuntimeException('Only HTTPS URLs are allowed.');
        }

        // Before the name is looked up, so a refused address causes no traffic at all.
        $port = $parts['port'] ?? Url::defaultPort($parts['scheme']);
        if ($this->allowedPorts !== null && !in_array($port, $this->allowedPorts, true)) {
            throw new \RuntimeException('Port ' . $port . ' is not allowed (FCC_ALLOWED_PORTS).');
        }

        $addresses = $this->addresses($host);
        if ($addresses === []) {
            throw new \RuntimeException('Unable to resolve host IP.');
        }

        // Every record counts, not only the one that is used: a mixed answer is not a public site.
        if (!$mayBePrivate) {
            foreach ($addresses as $address) {
                if (!self::isPublicIp($address)) {
                    throw new \RuntimeException('Resolved IP is private or reserved.');
                }
            }
        }

        $target = $parts['scheme'] . '://' . (str_contains($host, ':') ? '[' . $host . ']' : $host)
            . ($parts['port'] === null ? '' : ':' . $port)
            . $this->encode(($parts['path'] === '' ? '/' : $parts['path']) . $parts['query']);

        return ['url' => $target, 'host' => $host, 'port' => $port, 'ip' => $addresses[0]];
    }

    public static function isPublicIp(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 16) {
            // IPv4 inside IPv6 is as public as the IPv4 address.
            $embedded = HostName::embeddedIpv4($ip);
            if ($embedded !== null) {
                return self::isPublicIp($embedded);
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
