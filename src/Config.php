<?php

declare(strict_types=1);

namespace ForbiddenChecker;

use ForbiddenChecker\Infrastructure\Notification\WebhookSigner;
use ForbiddenChecker\Support\ConfigurationException;
use ForbiddenChecker\Support\EnvLoader;
use ForbiddenChecker\Support\HostName;
use ForbiddenChecker\Support\StoragePermissions;

final class Config
{
    private const SUPPORTED_LOCALES = [
        'en-US',
        'tr-TR',
        'es-ES',
        'fr-FR',
        'de-DE',
        'it-IT',
        'pt-BR',
        'nl-NL',
        'ar-SA',
        'ru-RU',
    ];

    /**
     * @return array<string, mixed>
     */
    public static function load(?string $root = null): array
    {
        $root ??= dirname(__DIR__);
        EnvLoader::load($root . '/.env');

        $dbPath = self::path($root, self::string('FCC_DB_PATH', 'storage/checker.sqlite'));
        $logFile = self::path($root, self::string('FCC_LOG_FILE', 'storage/logs/app.log'));
        StoragePermissions::restrictNewFiles($dbPath);

        $storageDir = $root . '/storage';
        if (!is_dir($storageDir)) {
            mkdir($storageDir, 0775, true);
        }

        $logDir = $storageDir . '/logs';
        if (!is_dir($logDir)) {
            mkdir($logDir, 0775, true);
        }

        $reportDir = $storageDir . '/reports';
        if (!is_dir($reportDir)) {
            mkdir($reportDir, 0775, true);
        }

        StoragePermissions::tighten($storageDir, $dbPath, $logFile);

        $defaultLocale = self::string('FCC_DEFAULT_LOCALE', 'en-US');

        return [
            'app_name' => self::string('FCC_APP_NAME', 'Cybokron Forbidden Content Checker v3'),
            'app_env' => self::string('FCC_APP_ENV', 'production'),
            // Debug mode puts internal messages into answers, which must not happen in production.
            'app_debug' => self::bool('FCC_APP_DEBUG', false) && self::string('FCC_APP_ENV', 'production') !== 'production',
            'app_secret' => self::string('FCC_APP_SECRET', ''),
            'default_locale' => in_array($defaultLocale, self::SUPPORTED_LOCALES, true) ? $defaultLocale : 'en-US',
            'db_path' => $dbPath,
            'log_file' => $logFile,
            'report_dir' => $reportDir,
            // Next to the data it belongs to, like the sessions.
            'report_key_file' => dirname($dbPath) . '/keys/report-signing.pem',
            'max_concurrency' => self::int('FCC_MAX_CONCURRENCY', 5, 1),
            'request_timeout' => self::int('FCC_REQUEST_TIMEOUT', 15, 1),
            'max_pages' => self::int('FCC_MAX_PAGES', 3, 1),
            'max_results_per_keyword' => self::int('FCC_MAX_RESULTS_PER_KEYWORD', 5, 1),
            'max_retries' => self::int('FCC_MAX_RETRIES', 2, 0),
            'max_response_bytes' => self::int('FCC_MAX_RESPONSE_BYTES', 5 * 1024 * 1024, 1024),
            'max_sitemap_bytes' => self::int('FCC_MAX_SITEMAP_BYTES', 10 * 1024 * 1024, 1024),
            'max_targets_per_scan' => self::int('FCC_MAX_TARGETS_PER_SCAN', 1000, 1),
            'max_keywords_per_scan' => self::int('FCC_MAX_KEYWORDS_PER_SCAN', 100, 1),
            'max_checks_per_scan' => self::int('FCC_MAX_CHECKS_PER_SCAN', 10000, 1),
            'max_checks_per_sync_scan' => self::int('FCC_MAX_CHECKS_PER_SYNC_SCAN', 50, 1),
            'max_queued_scans_per_user' => self::int('FCC_MAX_QUEUED_SCANS_PER_USER', 100, 1),
            'max_sitemap_requests' => self::int('FCC_MAX_SITEMAP_REQUESTS', 50, 1),
            'allowed_ports' => self::ports('FCC_ALLOWED_PORTS', '80,443'),
            'allow_private_network' => self::bool('FCC_ALLOW_PRIVATE_NETWORK', false),
            'session_name' => self::string('FCC_SESSION_NAME', 'fcc_session'),
            'session_idle_sec' => self::int('FCC_SESSION_IDLE_SEC', 7200, 60),
            'session_max_sec' => self::int('FCC_SESSION_MAX_SEC', 43200, 60),
            'api_token_days' => self::int('FCC_API_TOKEN_DAYS', 90, 1),
            'api_token_max_days' => self::int('FCC_API_TOKEN_MAX_DAYS', 365, 1),
            'audit_retention_days' => self::int('FCC_AUDIT_RETENTION_DAYS', 365, 1),
            'hsts_max_age' => self::int('FCC_HSTS_MAX_AGE', 0, 0),
            'webhook_secret' => self::webhookSecret('FCC_WEBHOOK_SECRET'),
            'webhook_internal_hosts' => self::hosts('FCC_WEBHOOK_INTERNAL_HOSTS'),
            'webhook_url' => self::string('FCC_WEBHOOK_URL', ''),
            'email_from' => self::string('FCC_EMAIL_FROM', 'noreply@example.com'),
            'email_enabled' => self::bool('FCC_EMAIL_ENABLED', false),
            'rate_limit_global' => self::int('FCC_RATE_LIMIT_GLOBAL', 300, 1),
            'rate_limit_user' => self::int('FCC_RATE_LIMIT_USER', 120, 1),
            'rate_limit_window_sec' => self::int('FCC_RATE_LIMIT_WINDOW_SEC', 60, 1),
            'trusted_proxies' => preg_split('/[\s,]+/', self::string('FCC_TRUSTED_PROXIES', ''), -1, PREG_SPLIT_NO_EMPTY) ?: [],
            'worker_stale_after_sec' => self::int('FCC_WORKER_STALE_AFTER_SEC', 120, 1),
            'compat_legacy_enabled' => self::bool('FCC_COMPAT_LEGACY_ENABLED', true),
            'update_enabled' => self::bool('FCC_UPDATE_ENABLED', true),
            'update_repo' => self::string('FCC_UPDATE_REPO', 'ercanatay/cybokron-forbidden-content-checker'),
            'update_remote' => self::string('FCC_UPDATE_REMOTE', 'origin'),
            'update_branch' => self::string('FCC_UPDATE_BRANCH', 'main'),
            'update_check_interval_sec' => self::int('FCC_UPDATE_CHECK_INTERVAL_SEC', 21600, 0),
            'update_require_approval' => self::bool('FCC_UPDATE_REQUIRE_APPROVAL', true),
            'update_allow_zip_fallback' => self::bool('FCC_UPDATE_ALLOW_ZIP_FALLBACK', true),
            'github_token' => self::string('FCC_GITHUB_TOKEN', ''),
            'supported_locales' => self::SUPPORTED_LOCALES,
        ];
    }

    private static function string(string $key, string $default): string
    {
        $value = getenv($key);

        return $value === false || $value === '' ? $default : $value;
    }

    private static function bool(string $key, bool $default): bool
    {
        return filter_var(self::string($key, $default ? '1' : '0'), FILTER_VALIDATE_BOOL);
    }

    private static function int(string $key, int $default, int $min): int
    {
        return max($min, (int) self::string($key, (string) $default));
    }

    private static function webhookSecret(string $key): string
    {
        $secret = self::string($key, '');
        if ($secret !== '' && !WebhookSigner::isUsableSecret($secret)) {
            throw new ConfigurationException($key . ' must have at least 16 characters, or "whsec_" and Base64.');
        }

        return $secret;
    }

    /**
     * @return array<int, string> Canonical host names
     */
    private static function hosts(string $key): array
    {
        $hosts = [];
        foreach (preg_split('/[\s,]+/', self::string($key, ''), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $entry) {
            $host = HostName::canonical($entry);
            if ($host === null) {
                throw new ConfigurationException($key . ' must be a list of host names or addresses without port.');
            }
            $hosts[] = $host;
        }

        return $hosts;
    }

    /**
     * @return array<int, int>|null null: every port ("*")
     */
    private static function ports(string $key, string $default): ?array
    {
        $value = trim(self::string($key, $default));
        if ($value === '*') {
            return null;
        }

        $ports = preg_split('/[\s,]+/', $value, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        foreach ($ports as $port) {
            if (preg_match('/^\d{1,5}$/D', $port) !== 1 || (int) $port < 1 || (int) $port > 65535) {
                throw new ConfigurationException($key . ' must be a list of port numbers like 80,443, or * for every port.');
            }
        }

        return array_map('intval', $ports);
    }

    /**
     * Relative paths are anchored to the project root; the working directory differs
     * between PHP-FPM (public/), CLI and cron.
     */
    private static function path(string $root, string $path): string
    {
        if (str_starts_with($path, '/') || preg_match('~^[A-Za-z]:[\\\\/]~', $path) === 1) {
            return $path;
        }

        return $root . '/' . $path;
    }
}
