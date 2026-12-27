<?php

declare(strict_types=1);

namespace ForbiddenChecker\Support;

final class HostName
{
    /**
     * The one spelling of a host that checks, policies and connections agree on: lower-case ASCII
     * without trailing dot, IPv4 in dotted decimal, IPv6 without brackets. An IPv6 spelling of an IPv4
     * address (mapped, NAT64) leads to the same server and becomes the IPv4 address. cURL rewrites
     * other spellings ("¹" to "1", "%2e" to ".") after a check, which must therefore never see them.
     *
     * @return string|null null when the host has no safe spelling
     */
    public static function canonical(string $host): ?string
    {
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $address = substr($host, 1, -1);

            return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
                ? self::embeddedIpv4($address) ?? (string) inet_ntop((string) inet_pton($address))
                : null;
        }

        if (preg_match('/[^\x00-\x7F]/', $host) === 1) {
            $host = function_exists('idn_to_ascii')
                ? (string) idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46)
                : '';
        }

        $host = strtolower($host);
        if (str_ends_with($host, '.')) {
            $host = substr($host, 0, -1);
        }
        if (strlen($host) > 253 || preg_match('/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/D', $host) !== 1) {
            return null;
        }

        // A numeric last label makes the whole host an IPv4 address: 127.1, 0x7f000001, 2130706433.
        if (preg_match('/(?:^|\.)(?:\d+|0x[0-9a-f]*)$/D', $host) === 1) {
            return self::ipv4($host);
        }

        return $host;
    }

    /** IPv4 address inside a mapped (::ffff:0:0/96) or NAT64 (64:ff9b::/96) IPv6 address. */
    public static function embeddedIpv4(string $ipv6): ?string
    {
        $packed = (string) @inet_pton($ipv6);
        foreach (["\0\0\0\0\0\0\0\0\0\0\xFF\xFF", "\x00\x64\xFF\x9B\0\0\0\0\0\0\0\0"] as $prefix) {
            if (strlen($packed) === 16 && str_starts_with($packed, $prefix)) {
                return (string) inet_ntop(substr($packed, 12));
            }
        }

        return null;
    }

    /**
     * IPv4 address in any spelling that inet_aton() knows: one to four parts, decimal, octal ("0177")
     * or hexadecimal ("0x7f"), where the last part fills the remaining bytes. Not left to the system,
     * because C libraries disagree: glibc looks up hexadecimal hosts as names.
     */
    private static function ipv4(string $host): ?string
    {
        $parts = explode('.', $host);
        $last = count($parts) - 1;
        if ($last > 3) {
            return null;
        }

        $address = 0;
        foreach ($parts as $i => $part) {
            $base = match (1) {
                preg_match('/^0x[0-9a-f]+$/D', $part) => 16,
                preg_match('/^0[0-7]*$/D', $part) => 8,
                preg_match('/^[1-9][0-9]*$/D', $part) => 10,
                default => null,
            };
            // Too large numbers become PHP_INT_MAX, which is beyond every limit.
            $value = $base === null ? -1 : intval($part, $base);
            $bytes = $i === $last ? 4 - $last : 1;
            if ($value < 0 || $value >= 256 ** $bytes) {
                return null;
            }
            $address += $value << ($i === $last ? 0 : 8 * (3 - $i));
        }

        return long2ip($address);
    }
}
