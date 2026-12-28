<?php

declare(strict_types=1);

use ForbiddenChecker\App;
use ForbiddenChecker\Config;
use ForbiddenChecker\Domain\Auth\TokenScope;
use ForbiddenChecker\Domain\Scan\LimitExceededException;
use ForbiddenChecker\Http\Controllers\AuthController;
use ForbiddenChecker\Http\Controllers\ConfigController;
use ForbiddenChecker\Http\Controllers\HealthController;
use ForbiddenChecker\Http\Controllers\LocaleController;
use ForbiddenChecker\Http\Controllers\ReportController;
use ForbiddenChecker\Http\Controllers\ScanController;
use ForbiddenChecker\Http\Controllers\UiController;
use ForbiddenChecker\Http\Controllers\UpdateController;
use ForbiddenChecker\Http\Controllers\FeatureController;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;
use ForbiddenChecker\Http\Router;
use ForbiddenChecker\Support\ConfigurationException;
use ForbiddenChecker\Support\Utils;

if (!class_exists(App::class)) {
    $autoload = dirname(__DIR__) . '/vendor/autoload.php';
    if (is_file($autoload)) {
        require_once $autoload;
    } else {
        spl_autoload_register(static function (string $class): void {
            $prefix = 'ForbiddenChecker\\';
            if (!str_starts_with($class, $prefix)) {
                return;
            }

            $relative = substr($class, strlen($prefix));
            $path = dirname(__DIR__) . '/src/' . str_replace('\\', '/', $relative) . '.php';
            if (is_file($path)) {
                require_once $path;
            }
        });
    }
}

/**
 * @return array{0: App, 1: Router, 2: Request}
 */
function fcc_bootstrap(): array
{
    fcc_harden_output();
    $config = Config::load();
    $request = Request::fromGlobals($config['trusted_proxies']);
    if ($config['hsts_max_age'] > 0 && $request->isHttps()) {
        header('Strict-Transport-Security: max-age=' . $config['hsts_max_age']);
    }
    fcc_resume_session($config, $request);

    $app = new App($config);
    $router = new Router();

    $ui = new UiController($app);
    $auth = new AuthController($app);
    $locale = new LocaleController($app);
    $scan = new ScanController($app);
    $report = new ReportController($app);
    $health = new HealthController($app);
    $configController = new ConfigController($app);
    $updateController = new UpdateController($app);
    $featureController = new FeatureController($app);

    $router->add('GET', '/', [$ui, 'app']);
    $router->add('GET', '/index.php', [$ui, 'app']);
    $router->add('GET', '/forbidden_checker.php', [$ui, 'app']);

    $router->add('POST', '/api/v1/auth/login', [$auth, 'login']);
    $router->add('POST', '/api/v1/auth/logout', [$auth, 'logout']);
    $router->add('POST', '/api/v1/auth/tokens', [$auth, 'issueToken']);
    $router->add('GET', '/api/v1/auth/tokens', [$auth, 'listTokens']);
    $router->add('DELETE', '/api/v1/auth/tokens/{id}', [$auth, 'revokeToken']);
    $router->add('GET', '/api/v1/me', [$auth, 'me']);

    $router->add('GET', '/api/v1/locales', [$locale, 'list']);

    $router->add('POST', '/api/v1/scans', [$scan, 'create']);
    $router->add('GET', '/api/v1/scans/{id}', [$scan, 'show']);
    $router->add('GET', '/api/v1/scans/{id}/results', [$scan, 'results']);
    $router->add('GET', '/api/v1/scans/{id}/diff/{baselineId}', [$scan, 'diff']);
    $router->add('POST', '/api/v1/scans/{id}/cancel', [$scan, 'cancel']);
    $router->add('GET', '/api/v1/analytics/trends', [$scan, 'trends']);

    $router->add('GET', '/api/v1/reports/{id}.{format}.sig', [$report, 'signature']); // before the next one, which matches it too
    $router->add('GET', '/api/v1/reports/{id}.{format}', [$report, 'download']);
    $router->add('GET', '/api/v1/reports/certificate', [$report, 'certificate']);

    $router->add('GET', '/api/v1/domain-policies', [$configController, 'listDomainPolicies']);
    $router->add('POST', '/api/v1/domain-policies', [$configController, 'upsertDomainPolicy']);
    $router->add('DELETE', '/api/v1/domain-policies/{id}', [$configController, 'deleteDomainPolicy']);
    $router->add('GET', '/api/v1/suppression-rules', [$configController, 'listSuppressionRules']);
    $router->add('POST', '/api/v1/suppression-rules', [$configController, 'createSuppressionRule']);
    $router->add('POST', '/api/v1/suppression-rules/{id}/toggle', [$configController, 'toggleSuppressionRule']);
    $router->add('GET', '/api/v1/scan-profiles', [$configController, 'listScanProfiles']);
    $router->add('POST', '/api/v1/scan-profiles', [$configController, 'createScanProfile']);
    $router->add('GET', '/api/v1/keyword-sets', [$configController, 'listKeywordSets']);
    $router->add('POST', '/api/v1/keyword-sets', [$configController, 'createKeywordSet']);

    $router->add('GET', '/api/v1/healthz', [$health, 'healthz']);
    $router->add('GET', '/api/v1/readyz', [$health, 'readyz']);
    $router->add('GET', '/api/v1/metrics', [$health, 'metrics']);

    $router->add('GET', '/api/v1/updates/status', [$updateController, 'status']);
    $router->add('POST', '/api/v1/updates/check', [$updateController, 'check']);
    $router->add('POST', '/api/v1/updates/approve', [$updateController, 'approve']);
    $router->add('POST', '/api/v1/updates/revoke-approval', [$updateController, 'revokeApproval']);

    // Sitemap discovery
    $router->add('POST', '/api/v1/sitemap/discover', [$featureController, 'discoverSitemap']);

    // Bulk URL import
    $router->add('POST', '/api/v1/bulk-import', [$featureController, 'bulkImport']);

    // Tags
    $router->add('GET', '/api/v1/tags', [$featureController, 'listTags']);
    $router->add('POST', '/api/v1/tags', [$featureController, 'createTag']);
    $router->add('DELETE', '/api/v1/tags/{id}', [$featureController, 'deleteTag']);
    $router->add('POST', '/api/v1/scans/{id}/tags', [$featureController, 'attachTags']);
    $router->add('GET', '/api/v1/scans/{id}/tags', [$featureController, 'scanJobTags']);

    // Scheduled scans
    $router->add('GET', '/api/v1/schedules', [$featureController, 'listSchedules']);
    $router->add('POST', '/api/v1/schedules', [$featureController, 'createSchedule']);
    $router->add('POST', '/api/v1/schedules/{id}/toggle', [$featureController, 'toggleSchedule']);
    $router->add('DELETE', '/api/v1/schedules/{id}', [$featureController, 'deleteSchedule']);

    // Dashboard
    $router->add('GET', '/api/v1/dashboard', [$featureController, 'dashboard']);

    return [$app, $router, $request];
}

/**
 * Keeps PHP messages out of web answers and sends the headers all of them have in common.
 */
function fcc_harden_output(): void
{
    if (PHP_SAPI === 'cli') {
        return;
    }

    ini_set('display_errors', '0');
    ini_set('log_errors', '1');

    header_remove('X-Powered-By');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: same-origin');
    header('Permissions-Policy: camera=(), geolocation=(), microphone=(), payment=(), usb=()');
    // For data and errors; the page of the interface replaces it.
    header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
}

/**
 * Prepares sessions and continues the one of the request. A session starts only with a login:
 * otherwise every anonymous request would leave a file behind.
 *
 * @param array<string, mixed> $config
 */
function fcc_resume_session(array $config, Request $request): void
{
    if (PHP_SAPI === 'cli' || $request->bearerToken() !== null) {
        return;
    }

    // Own directory: other applications of the server share the default one and their sessions
    // must not be valid here.
    $directory = dirname((string) $config['db_path']) . '/sessions';
    if (!is_dir($directory)) {
        @mkdir($directory, 0700, true);
    }
    ini_set('session.save_handler', 'files');
    ini_set('session.save_path', $directory);
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.gc_maxlifetime', (string) $config['session_max_sec']);
    ini_set('session.gc_probability', '1');
    ini_set('session.gc_divisor', '100');
    session_cache_limiter('');

    session_name((string) $config['session_name']);
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'domain' => '',
        'secure' => $request->isHttps(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    if ($request->cookie((string) $config['session_name']) === null) {
        return;
    }

    session_start();
    if ($_SESSION === []) {
        // Unknown or expired cookie.
        session_destroy();
    }
}

/**
 * Last-resort handler for web requests: log the error, answer with the JSON envelope.
 */
function fcc_handle_exception(\Throwable $e): void
{
    $traceId = Utils::traceId();
    error_log('[fcc ' . $traceId . '] ' . $e);

    if ($e instanceof ConfigurationException) {
        Response::envelopeError('setup_required', 'The application is not set up yet. See the server log.', 'en-US', $traceId, [], 503);
        return;
    }

    Response::envelopeError('internal_error', 'An internal error occurred.', 'en-US', $traceId, [], 500);
}

function fcc_legacy_scan_response(): void
{
    [$app, , $request] = fcc_bootstrap();

    if (!$app->config()['compat_legacy_enabled']) {
        Response::json(['error' => 'The legacy endpoint is turned off. Use /api/v1/scans.'], 410);
        return;
    }

    $user = $app->auth()->currentUser($request);
    if (!$app->enforceRateLimit($request, $user)) {
        Response::json(['error' => 'Rate limit exceeded'], 429);
        return;
    }
    if (!$user) {
        Response::json(['error' => 'Unauthorized legacy request'], 401);
        return;
    }

    // Same roles and scope as POST /api/v1/scans.
    if (!Utils::hasAnyRole((array) ($user['roles'] ?? []), ['admin', 'analyst']) || !TokenScope::permits($user, TokenScope::SCAN_WRITE)) {
        Response::json(['error' => 'Forbidden legacy request'], 403);
        return;
    }

    if ($user['auth_type'] !== 'token' && !$app->csrf()->validate($request->header('X-CSRF-Token'))) {
        Response::json(['error' => 'Invalid CSRF token'], 419);
        return;
    }
    if ($request->isBodyLargerThan(Request::MAX_BODY_BYTES)) {
        Response::json(['error' => 'Request too large'], 413);
        return;
    }

    $input = $request->json();

    $domain = trim(Utils::text($input['domain'] ?? ''));
    $extra = trim(Utils::text($input['extraKeywords'] ?? ''));

    if ($domain === '') {
        Response::json(['error' => 'Invalid or missing domain'], 400);
        return;
    }

    $keywords = ['casino'];
    if ($extra !== '') {
        foreach (explode(',', $extra) as $item) {
            $kw = trim($item);
            if ($kw !== '') {
                $keywords[] = $kw;
            }
        }
    }
    $keywords = array_values(array_unique($keywords));

    $legacyUserId = (int) $user['id'];

    try {
        $scan = $app->scan()->createScanJob($legacyUserId, [
            'targets' => [$domain],
            'keywords' => $keywords,
            'sync' => true,
            'keywordMode' => 'exact',
        ], true);
        $app->auth()->audit($legacyUserId, 'scan.created', ['id' => (int) $scan['id'], 'targets' => (int) $scan['target_count'], 'via' => 'legacy']);
    } catch (LimitExceededException $e) {
        Response::json(['error' => $e->getMessage()], 422);
        return;
    }
    $job = $app->scan()->processScanJob((int) $scan['id'], 'compat-shim');

    $results = $app->scan()->getScanResults((int) $job['id']);

    $casino = [];
    $extraResults = [];
    $fetchDetails = [];
    $error = null;

    foreach ($results as $row) {
        if (isset($row['fetch_details_json']) && is_string($row['fetch_details_json'])) {
            $decodedFetch = json_decode($row['fetch_details_json'], true);
            if (is_array($decodedFetch)) {
                $fetchDetails = array_merge($fetchDetails, $decodedFetch);
            }
        }

        if (!empty($row['error_message']) && $error === null) {
            $error = (string) $row['error_message'];
        }

        if (!empty($row['keyword'])) {
            $tuple = [
                (string) ($row['title'] ?? ''),
                (string) ($row['url'] ?? ''),
                (string) ($row['keyword'] ?? ''),
            ];
            if (strcasecmp((string) $row['keyword'], 'casino') === 0) {
                $casino[] = $tuple;
            } else {
                $extraResults[] = $tuple;
            }
        }
    }

    $status = (string) ($job['status'] ?? 'failed');
    Response::json([
        'domain' => $domain,
        'baseUrl' => $results[0]['base_url'] ?? $domain,
        'casinoResults' => $casino,
        'extraKeywordResults' => $extraResults,
        'status' => in_array($status, ['completed', 'partial'], true) ? 'completed' : 'error',
        'error' => $error,
        'fetchDetails' => $fetchDetails,
        'deprecation' => 'Legacy endpoint is deprecated. Use /api/v1/scans.',
    ], 200, [
        'X-FCC-Deprecated' => 'true',
    ]);
}
