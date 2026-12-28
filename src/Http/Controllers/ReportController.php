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
        $this->export($request, $params, static function (array $report, string $content, ?string $signature): void {
            // PDF reports contain their signature. The others have it next to them, for these very bytes.
            Response::download($content, $report['mime'], $report['name'], $signature === null ? [] : ['X-FCC-Report-Signature' => base64_encode($signature)]);
        });
    }

    /**
     * The same signature as a file. A finished scan does not change, so it fits every download.
     *
     * @param array<string, string> $params
     */
    public function signature(Request $request, array $params): void
    {
        $this->export($request, $params, function (array $report, string $content, ?string $signature, string $locale): void {
            if ($signature === null) {
                Response::envelopeError('not_found', $this->app->translator()->t('error.not_found', $locale), $locale, Utils::traceId(), ['reason' => 'signed_inside'], 404);
                return;
            }
            Response::download($signature, 'application/pkcs7-signature', $report['name'] . '.sig');
        });
    }

    /**
     * @param array<string, string> $params
     * @param callable(array<string, string>, string, string|null, string): void $send Gets the report, its content, its detached signature and the locale
     */
    private function export(Request $request, array $params, callable $send): void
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
            // Read once, so that exactly the signed bytes are sent.
            $content = @file_get_contents($report['path']);
            if ($content === false) {
                throw new \RuntimeException('Unable to read the report.');
            }
            $send($report, $content, $report['mime'] === 'application/pdf' ? null : $this->app->reports()->sign($content), $locale);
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
