<?php

declare(strict_types=1);

namespace ForbiddenChecker\Support;

final class HostName
{
    /**
     * The one spelling of a host that checks, policies and connections agree on: lower-case ASCII
     * without trailing dot, IPv4 in dotted decimal, IPv6 without brackets. cURL rewrites other
     * spellings ("¹" to "1", "%2e" to ".") after a check, which must therefore never see them.
     *
     * @return string|null null when the host has no safe spelling
     */
    public static function canonical(string $host): ?string
    {
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $address = substr($host, 1, -1);

            return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false
                ? (string) inet_ntop((string) inet_pton($address))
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
            $address = gethostbyname($host);

            return filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $address : null;
        }

        return $host;
    }
}
