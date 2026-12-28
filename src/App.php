<?php

declare(strict_types=1);

namespace ForbiddenChecker;

use ForbiddenChecker\Domain\Analytics\DashboardService;
use ForbiddenChecker\Domain\Analytics\TrendService;
use ForbiddenChecker\Domain\Auth\AuthService;
use ForbiddenChecker\Domain\Auth\TotpService;
use ForbiddenChecker\Domain\Auth\UserService;
use ForbiddenChecker\Domain\I18n\Translator;
use ForbiddenChecker\Domain\Scan\BulkImportService;
use ForbiddenChecker\Domain\Scan\DomainPolicy;
use ForbiddenChecker\Domain\Scan\ResultScorer;
use ForbiddenChecker\Domain\Scan\ScanLimits;
use ForbiddenChecker\Domain\Scan\ScanService;
use ForbiddenChecker\Domain\Scan\Scanner;
use ForbiddenChecker\Domain\Scan\ScheduleService;
use ForbiddenChecker\Domain\Scan\SitemapDiscovery;
use ForbiddenChecker\Domain\Scan\SuppressionService;
use ForbiddenChecker\Domain\Scan\TagService;
use ForbiddenChecker\Domain\Scan\UrlNormalizer;
use ForbiddenChecker\Domain\Update\UpdateApplier;
use ForbiddenChecker\Domain\Update\UpdateService;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Infrastructure\Audit\AuditLog;
use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Export\ReportExporter;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Notification\NotificationService;
use ForbiddenChecker\Infrastructure\Notification\WebhookSigner;
use ForbiddenChecker\Infrastructure\Observability\MetricsService;
use ForbiddenChecker\Infrastructure\Queue\QueueService;
use ForbiddenChecker\Infrastructure\Security\Credentials;
use ForbiddenChecker\Infrastructure\Security\CsrfTokenManager;
use ForbiddenChecker\Infrastructure\Security\RateLimiter;
use ForbiddenChecker\Infrastructure\Security\ReportSigner;
use ForbiddenChecker\Infrastructure\Security\SafeHttpClient;
use ForbiddenChecker\Infrastructure\Security\SecretBox;
use ForbiddenChecker\Infrastructure\Security\SsrfGuard;
use ForbiddenChecker\Infrastructure\Update\CommandRunner;
use ForbiddenChecker\Infrastructure\Update\GitHubReleaseClient;
use ForbiddenChecker\Infrastructure\Update\UpdateStateRepository;
use ForbiddenChecker\Infrastructure\Update\VersionComparator;
use ForbiddenChecker\Support\ConfigurationException;
use PDO;

final class App
{
    private Database $db;
    private Logger $logger;
    private Translator $translator;
    private CsrfTokenManager $csrfTokenManager;
    private RateLimiter $rateLimiter;
    private AuthService $authService;
    private UserService $userService;
    private ScanService $scanService;
    private QueueService $queueService;
    private MetricsService $metricsService;
    private ReportExporter $reportExporter;
    private ReportSigner $reportSigner;
    private UpdateService $updateService;
    private UpdateApplier $updateApplier;
    private TagService $tagService;
    private ScheduleService $scheduleService;
    private SitemapDiscovery $sitemapDiscovery;
    private BulkImportService $bulkImportService;
    private DashboardService $dashboardService;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(private readonly array $config)
    {
        if (!Credentials::isUsableSecret((string) $config['app_secret'])) {
            throw new ConfigurationException('FCC_APP_SECRET is not set or is a published example value. Set a long random value.');
        }

        $this->db = new Database((string) $config['db_path']);
        $this->logger = new Logger((string) $config['log_file'], (bool) $config['app_debug']);
        $this->translator = new Translator($config, dirname(__DIR__) . '/locales');
        $this->csrfTokenManager = new CsrfTokenManager();
        $this->rateLimiter = new RateLimiter($this->db->pdo(), (int) $config['rate_limit_window_sec']);

        $migrator = new Migrator($this->db->pdo(), dirname(__DIR__) . '/database/schema.sql');
        $migrator->migrate();

        $this->queueService = new QueueService($this->db->pdo(), (int) $config['worker_stale_after_sec']);
        $this->metricsService = new MetricsService($this->db->pdo());

        $totpService = new TotpService();
        $this->authService = new AuthService(
            $this->db->pdo(),
            $this->logger,
            $totpService,
            (string) $config['session_name'],
            (string) $config['app_secret'],
            (int) $config['session_idle_sec'],
            (int) $config['session_max_sec'],
            (int) $config['api_token_days'],
            (int) $config['api_token_max_days'],
            new AuditLog($this->db->pdo(), (int) $config['audit_retention_days'])
        );
        $this->authService->encryptMfaSecrets();
        $this->userService = new UserService($this->db->pdo(), $this->authService);

        $urlNormalizer = new UrlNormalizer();
        $domainPolicy = new DomainPolicy($this->db->pdo());
        $httpClient = new SafeHttpClient(
            new SsrfGuard((bool) $config['allow_private_network'], null, $config['allowed_ports']),
            (int) $config['request_timeout'],
            $domainPolicy->isAllowed(...)
        );
        $notificationService = new NotificationService(
            $this->db->pdo(),
            $this->logger,
            new SafeHttpClient(
                new SsrfGuard((bool) $config['allow_private_network'], internalHosts: $config['webhook_internal_hosts'], requireHttps: true),
                min(8, (int) $config['request_timeout'])
            ),
            (string) $config['webhook_url'],
            $this->webhookSecret(),
            new SecretBox((string) $config['app_secret'], 'webhook-secret'),
            (int) $config['max_retries'],
            (bool) $config['email_enabled'],
            (string) $config['email_from']
        );
        $notificationService->encryptWebhookSecrets();
        $scanService = new ScanService(
            $this->db->pdo(),
            new Scanner(
                $urlNormalizer,
                new ResultScorer(),
                new SuppressionService($this->db->pdo(), $this->logger),
                $httpClient,
                (int) $config['max_retries'],
                (int) $config['max_pages'],
                (int) $config['max_results_per_keyword'],
                (int) $config['max_response_bytes']
            ),
            $urlNormalizer,
            $domainPolicy,
            $this->queueService,
            $notificationService,
            new TrendService($this->db->pdo()),
            $this->logger,
            new ScanLimits(
                (int) $config['max_targets_per_scan'],
                (int) $config['max_keywords_per_scan'],
                (int) $config['max_checks_per_scan'],
                (int) $config['max_checks_per_sync_scan'],
                (int) $config['max_queued_scans_per_user']
            )
        );
        $this->scanService = $scanService;

        $this->tagService = new TagService($this->db->pdo());
        $this->scheduleService = new ScheduleService($this->db->pdo(), $this->scanService, $this->logger);
        $this->sitemapDiscovery = new SitemapDiscovery($httpClient, $urlNormalizer, $this->logger, (int) $config['max_sitemap_bytes'], (int) $config['max_sitemap_requests']);
        $this->bulkImportService = new BulkImportService($urlNormalizer);
        $this->dashboardService = new DashboardService($this->db->pdo());

        $this->reportSigner = new ReportSigner((string) $config['report_key_file']);
        $this->reportExporter = new ReportExporter($this->db->pdo(), (string) $config['report_dir'], $this->reportSigner);

        $versionComparator = new VersionComparator();
        $stateRepository = new UpdateStateRepository($this->db->pdo());
        $githubClient = new GitHubReleaseClient(
            (string) $config['update_repo'],
            (string) $config['github_token'],
            $versionComparator
        );

        $this->updateService = new UpdateService(
            $stateRepository,
            $githubClient,
            $versionComparator,
            $this->logger,
            $this->db->pdo(),
            dirname(__DIR__),
            (bool) $config['update_enabled'],
            (int) $config['update_check_interval_sec'],
            (bool) $config['update_require_approval']
        );

        $this->updateApplier = new UpdateApplier(
            $stateRepository,
            new CommandRunner(),
            $versionComparator,
            $this->logger,
            $this->db->pdo(),
            dirname(__DIR__),
            (string) $config['db_path'],
            (bool) $config['update_enabled'],
            (bool) $config['update_allow_zip_fallback'],
            (string) $config['update_repo'],
            (string) $config['update_remote'],
            (string) $config['update_branch'],
            (string) $config['github_token']
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function config(): array
    {
        return $this->config;
    }

    /** Signs webhooks that have no secret of their own. */
    public function webhookSecret(): string
    {
        return (string) $this->config['webhook_secret'] ?: WebhookSigner::derivedSecret((string) $this->config['app_secret']);
    }

    public function pdo(): PDO
    {
        return $this->db->pdo();
    }

    public function logger(): Logger
    {
        return $this->logger;
    }

    public function translator(): Translator
    {
        return $this->translator;
    }

    public function csrf(): CsrfTokenManager
    {
        return $this->csrfTokenManager;
    }

    public function auth(): AuthService
    {
        return $this->authService;
    }

    public function users(): UserService
    {
        return $this->userService;
    }

    public function scan(): ScanService
    {
        return $this->scanService;
    }

    public function queue(): QueueService
    {
        return $this->queueService;
    }

    public function metrics(): MetricsService
    {
        return $this->metricsService;
    }

    public function reports(): ReportExporter
    {
        return $this->reportExporter;
    }

    public function reportSigner(): ReportSigner
    {
        return $this->reportSigner;
    }

    public function updates(): UpdateService
    {
        return $this->updateService;
    }

    public function updateApplier(): UpdateApplier
    {
        return $this->updateApplier;
    }

    public function tags(): TagService
    {
        return $this->tagService;
    }

    public function schedules(): ScheduleService
    {
        return $this->scheduleService;
    }

    public function sitemapDiscovery(): SitemapDiscovery
    {
        return $this->sitemapDiscovery;
    }

    public function bulkImport(): BulkImportService
    {
        return $this->bulkImportService;
    }

    public function dashboard(): DashboardService
    {
        return $this->dashboardService;
    }

    /**
     * @param array<string, mixed>|null $user
     */
    public function enforceRateLimit(Request $request, ?array $user): bool
    {
        // A request beyond its own limit must not use up the shared one, and visitors who are not
        // logged in must not use up the one of those who are.
        $identifier = $user ? 'user:' . (string) $user['id'] : 'ip:' . Request::networkOf($request->ip());

        return $this->rateLimiter->check($identifier, (int) $this->config['rate_limit_user'])
            && $this->rateLimiter->check($user ? 'global:users' : 'global:visitors', (int) $this->config['rate_limit_global']);
    }
}
