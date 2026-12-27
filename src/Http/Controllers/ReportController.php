<?php

declare(strict_types=1);

namespace ForbiddenChecker\Http\Controllers;

use ForbiddenChecker\Domain\Auth\TokenScope;
use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Http\Response;
use ForbiddenChecker\Support\Utils;

final class ReportController extends ApiController
{
    /** Public: whoever receives a report needs it, and it contains nothing secret. */
    public function certificate(Request $request): void
    {
        $locale = $this->app->translator()->resolveLocale($request, null);
        if (!$this->checkAnonymousRateLimit($request, $locale)) {
            return;
        }

        // Creating the key is left to the first report; it is too much work for a visitor to cause.
        $certificate = $this->app->reportSigner()->certificate();
        if ($certificate === null) {
            Response::envelopeError('not_found', $this->app->translator()->t('error.not_found', $locale), $locale, Utils::traceId(), [], 404);
            return;
        }

        header('Cache-Control: no-store');
        header('Content-Type: application/x-pem-file');
        header('Content-Disposition: attachment; filename="report-certificate.pem"');
        echo $certificate;
    }

    /**
     * @param array<string, string> $params
     */
    public function download(Request $request, array $params): void
    {
        $user = $this->requireAuth($request, ['admin', 'analyst', 'viewer'], TokenScope::REPORT_READ);
        if (!$user) {
            return;
        }

        $scanId = (int) ($params['id'] ?? 0);
        $format = (string) ($params['format'] ?? 'csv');
        $locale = $this->app->translator()->resolveLocale($request, $user['locale'] ?? null);

        try {
            $report = $this->app->reports()->export($scanId, $format);
            Response::file($report['path'], $report['mime'], $report['name']);
        } catch (\Throwable $e) {
            Response::envelopeError(
                'report_export_failed',
                $this->app->translator()->t('error.report_export_failed', $locale),
                $locale,
                Utils::traceId(),
                ['reason' => $this->safeErrorMessage($e, 'report.export')],
                422
            );
        }
    }
}
