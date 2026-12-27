<?php

declare(strict_types=1);

$autoload = dirname(__DIR__) . '/vendor/autoload.php';
if (is_file($autoload)) {
    require_once $autoload;
} else {
    spl_autoload_register(static function (string $class): void {
        $prefixes = [
            'ForbiddenChecker\\Tests\\' => dirname(__DIR__) . '/tests/',
            'ForbiddenChecker\\' => dirname(__DIR__) . '/src/',
        ];

        foreach ($prefixes as $prefix => $basePath) {
            if (!str_starts_with($class, $prefix)) {
                continue;
            }

            $relative = substr($class, strlen($prefix));
            $path = $basePath . str_replace('\\', '/', $relative) . '.php';
            if (is_file($path)) {
                require_once $path;
                return;
            }
        }
    });
}

// The suite asserts built-in defaults; ignore the configuration of the host installation.
foreach (array_keys(getenv()) as $name) {
    if (str_starts_with((string) $name, 'FCC_')) {
        putenv((string) $name);
    }
}

// There are no built-in credentials; the suite brings its own.
putenv('FCC_APP_SECRET=test-secret-' . bin2hex(random_bytes(16)));
putenv('FCC_ADMIN_PASSWORD=Test-Admin-Password-1!');

$tests = [
    ForbiddenChecker\Tests\ConfigTest::class,
    ForbiddenChecker\Tests\RepositoryTest::class,
    ForbiddenChecker\Tests\UrlNormalizerTest::class,
    ForbiddenChecker\Tests\LocaleCompletenessTest::class,
    ForbiddenChecker\Tests\UiAssetsTest::class,
    ForbiddenChecker\Tests\UiBehaviorTest::class,
    ForbiddenChecker\Tests\ResultScorerTest::class,
    ForbiddenChecker\Tests\TotpServiceTest::class,
    ForbiddenChecker\Tests\SchemaTest::class,
    ForbiddenChecker\Tests\VersionComparatorTest::class,
    ForbiddenChecker\Tests\UpdateStateRepositoryTest::class,
    ForbiddenChecker\Tests\UpdateServiceTest::class,
    ForbiddenChecker\Tests\UpdateApplierTest::class,
    ForbiddenChecker\Tests\AuthServiceTest::class,
    ForbiddenChecker\Tests\FirstRunTest::class,
    ForbiddenChecker\Tests\TagServiceTest::class,
    ForbiddenChecker\Tests\BulkImportServiceTest::class,
    ForbiddenChecker\Tests\ScheduleServiceTest::class,
    ForbiddenChecker\Tests\DashboardServiceTest::class,
    ForbiddenChecker\Tests\CronExpressionTest::class,
    ForbiddenChecker\Tests\SafeHttpClientTest::class,
    ForbiddenChecker\Tests\ScanPipelineTest::class,
    ForbiddenChecker\Tests\WebhookTest::class,
    ForbiddenChecker\Tests\ReportExporterTest::class,
    ForbiddenChecker\Tests\LoggerTest::class,
    ForbiddenChecker\Tests\ConcurrencyTest::class,
    ForbiddenChecker\Tests\HttpApiTest::class,
    ForbiddenChecker\Tests\SessionSecurityTest::class,
    ForbiddenChecker\Tests\TokenScopeTest::class,
    ForbiddenChecker\Tests\LoginProtectionTest::class,
    ForbiddenChecker\Tests\WebHardeningTest::class,
    ForbiddenChecker\Tests\StoragePermissionsTest::class,
    ForbiddenChecker\Tests\ApacheAccessTest::class,
];

$totalAssertions = 0;
$failures = [];
$skipped = [];

foreach ($tests as $testClass) {
    try {
        $test = new $testClass();
        if (!method_exists($test, 'run')) {
            throw new RuntimeException('Missing run() method: ' . $testClass);
        }
        $test->run();
        if ($test->assertionCount() === 0) {
            $skipped[] = $testClass;
            fwrite(STDOUT, "[SKIP] {$testClass}\n");
            continue;
        }
        $totalAssertions += $test->assertionCount();
        fwrite(STDOUT, "[PASS] {$testClass}\n");
    } catch (Throwable $e) {
        $failures[] = [$testClass, $e->getMessage()];
        fwrite(STDOUT, "[FAIL] {$testClass} - {$e->getMessage()}\n");
    }
}

if (count($failures) > 0) {
    fwrite(STDOUT, "\nFailures: " . count($failures) . "\n");
    exit(1);
}

if (count($skipped) > 0) {
    fwrite(STDOUT, "\nINCOMPLETE: not run: " . implode(', ', $skipped) . ". The other tests passed. Assertions: {$totalAssertions}\n");
    exit(0);
}

fwrite(STDOUT, "\nAll tests passed. Assertions: {$totalAssertions}\n");
