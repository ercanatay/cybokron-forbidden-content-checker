<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Export;

use ForbiddenChecker\Infrastructure\Security\ReportSigner;
use PDO;
use ZipArchive;

final class ReportExporter
{
    private const MIME_TYPES = [
        'csv' => 'text/csv; charset=utf-8',
        'json' => 'application/json; charset=utf-8',
        'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        'pdf' => 'application/pdf',
    ];

    public function __construct(
        private readonly PDO $pdo,
        private readonly string $reportDir,
        private readonly ReportSigner $signer
    ) {
    }

    /**
     * @return array{path: string, mime: string, name: string}
     */
    public function export(int $scanJobId, string $format): array
    {
        $data = $this->fetchData($scanJobId);
        $format = strtolower($format);
        if ($format === 'xlsx' && !class_exists(ZipArchive::class)) {
            $format = 'csv';
        }
        if (!isset(self::MIME_TYPES[$format])) {
            throw new \RuntimeException('Unsupported report format.');
        }

        $name = 'scan-' . $scanJobId . '.' . $format;
        $path = $this->reportDir . '/' . $name;
        // Written aside: another download of the same report must not read, or sign, half of it.
        $temporary = $path . '.' . bin2hex(random_bytes(8));
        try {
            $stored = match ($format) {
                'csv' => @file_put_contents($temporary, $this->csv($scanJobId, $data)),
                'json' => @file_put_contents($temporary, $this->json($data)),
                'xlsx' => $this->writeXlsx($temporary, $scanJobId, $data),
                'pdf' => @file_put_contents($temporary, $this->signedPdf($scanJobId, $data)),
            };
            if ($stored === false || !@rename($temporary, $path)) {
                throw new \RuntimeException('Unable to store the report.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }

        return ['path' => $path, 'mime' => self::MIME_TYPES[$format], 'name' => $name];
    }

    /**
     * Detached signature (CMS, DER) of a CSV, JSON or XLSX report. PDF reports contain their own.
     *
     * @param string $content The report as it is handed out
     */
    public function sign(string $content): string
    {
        return $this->signer->sign($content);
    }

    /**
     * @return array<string, mixed>
     */
    private function fetchData(int $scanJobId): array
    {
        $jobStmt = $this->pdo->prepare('SELECT * FROM scan_jobs WHERE id = :id LIMIT 1');
        $jobStmt->execute([':id' => $scanJobId]);
        $job = $jobStmt->fetch();
        if (!$job) {
            throw new \RuntimeException('Scan job not found.');
        }

        $resultsStmt = $this->pdo->prepare(
            'SELECT sr.id, sr.target, sr.base_url, sr.status, sr.error_code, sr.error_message, sr.fetch_details_json,
                    sm.keyword, sm.title, sm.url, sm.source, sm.severity,
                    (SELECT COUNT(*) FROM scan_matches h WHERE h.scan_result_id = sr.id AND h.is_suppressed = 1) AS suppressed_matches
             FROM scan_results sr
             LEFT JOIN scan_matches sm ON sm.scan_result_id = sr.id AND sm.is_suppressed = 0
             WHERE sr.scan_job_id = :scan_job_id
             ORDER BY sr.id ASC, sm.id ASC'
        );
        $resultsStmt->execute([':scan_job_id' => $scanJobId]);

        $rows = $resultsStmt->fetchAll() ?: [];

        // Listed apart, so that nobody mistakes a site with hidden matches for a clean one.
        $suppressed = $this->pdo->prepare(
            'SELECT sr.target, sm.keyword, sm.title, sm.url, sm.source, sm.severity
             FROM scan_results sr
             JOIN scan_matches sm ON sm.scan_result_id = sr.id
             WHERE sr.scan_job_id = :scan_job_id AND sm.is_suppressed = 1
             ORDER BY sm.id ASC'
        );
        $suppressed->execute([':scan_job_id' => $scanJobId]);

        return ['job' => $job, 'rows' => $rows, 'suppressed' => $suppressed->fetchAll()];
    }

    /** @param array<string, mixed> $data */
    private function csv(int $scanJobId, array $data): string
    {
        $fh = fopen('php://temp', 'w+b');

        fwrite($fh, "\xEF\xBB\xBF");
        fputcsv($fh, ['scan_job_id', 'target', 'base_url', 'status', 'error_code', 'error_message', 'keyword', 'title', 'url', 'source', 'severity', 'suppressed_matches'], escape: '');

        foreach ($data['rows'] as $row) {
            fputcsv($fh, [
                $scanJobId,
                self::csvText($row['target'] ?? ''),
                self::csvText($row['base_url'] ?? ''),
                self::csvText($row['status'] ?? ''),
                self::csvText($row['error_code'] ?? ''),
                self::csvText($row['error_message'] ?? ''),
                self::csvText($row['keyword'] ?? ''),
                self::csvText($row['title'] ?? ''),
                self::csvText($row['url'] ?? ''),
                self::csvText($row['source'] ?? ''),
                $row['severity'] ?? '',
                $row['suppressed_matches'],
            ], escape: '');
        }

        rewind($fh);

        return (string) stream_get_contents($fh);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function writeXlsx(string $path, int $scanJobId, array $data): bool
    {
        $zip = new ZipArchive();
        if ($zip->open($path, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            throw new \RuntimeException('Unable to create XLSX report.');
        }

        $sheetRows = [];
        $sheetRows[] = ['scan_job_id', 'target', 'base_url', 'status', 'error_code', 'error_message', 'keyword', 'title', 'url', 'source', 'severity', 'suppressed_matches'];
        foreach ($data['rows'] as $row) {
            $sheetRows[] = [
                (string) $scanJobId,
                (string) ($row['target'] ?? ''),
                (string) ($row['base_url'] ?? ''),
                (string) ($row['status'] ?? ''),
                (string) ($row['error_code'] ?? ''),
                (string) ($row['error_message'] ?? ''),
                (string) ($row['keyword'] ?? ''),
                (string) ($row['title'] ?? ''),
                (string) ($row['url'] ?? ''),
                (string) ($row['source'] ?? ''),
                (string) ($row['severity'] ?? ''),
                (string) $row['suppressed_matches'],
            ];
        }

        $sheetXml = $this->buildSheetXml($sheetRows);

        $zip->addFromString('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>');

        $zip->addFromString('_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>');

        $zip->addFromString('xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Scan Report" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>');

        $zip->addFromString('xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>');

        $zip->addFromString('xl/worksheets/sheet1.xml', $sheetXml);
        // The same scan makes the same file, so that a signature that is fetched later fits.
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $zip->setMtimeIndex($i, (int) mktime(0, 0, 0, 1, 1, 1980));
        }

        return $zip->close();
    }

    /** @param array<string, mixed> $data */
    private function signedPdf(int $scanJobId, array $data): string
    {
        $summary = [
            'status' => $data['job']['status'] ?? 'unknown',
            'targets' => (int) ($data['job']['target_count'] ?? 0),
            'finished_at' => $data['job']['finished_at'] ?? null,
            // Targets without findings still yield one row (LEFT JOIN).
            'match_rows' => count(array_filter($data['rows'] ?? [], static fn (array $row): bool => $row['keyword'] !== null)),
        ];

        $suppressed = count($data['suppressed']);

        // The page shows the summary; the attachment has everything, in any script. Both are signed.
        $findings = $this->json($data);
        $time = time();
        $lines = [
            'Cybokron Forbidden Content Checker v3 - Signed Report',
            'Scan Job ID: ' . $scanJobId,
            'Status: ' . $summary['status'],
            'Targets: ' . $summary['targets'],
            'Match Rows: ' . $summary['match_rows'],
            ...($suppressed > 0 ? ['Hidden by suppression rules: ' . $suppressed] : []),
            'Finished (UTC): ' . ($summary['finished_at'] ?? '-'),
            'Generated: ' . gmdate('c', $time),
            '',
            'Only the text of links was checked, not the text of pages, scripts or images.',
            '',
            'All findings are in the attached file scan-' . $scanJobId . '.json. Its SHA-256:',
            hash('sha256', $findings),
            'This document is signed. SHA-256 fingerprint of the certificate:',
            ReportSigner::fingerprint($this->signer->certificateOrCreate()),
            'Check it with a PDF reader that supports signatures, or with bin/verify-report.php.',
        ];

        return SignedPdf::create($lines, 'scan-' . $scanJobId . '.json', $findings, $this->signer, $time);
    }

    /** @param array<string, mixed> $data */
    private function json(array $data): string
    {
        return json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    }

    /**
     * Spreadsheets run a cell that starts like a formula, and titles come from the scanned site. A
     * leading apostrophe makes it text.
     */
    private static function csvText(mixed $value): string
    {
        $value = (string) $value;

        return preg_match('/^[=+\-@\t\r\n]/', $value) === 1 && preg_match('/^[+-]?\d+(?:[.,]\d+)?$/D', $value) !== 1
            ? "'" . $value
            : $value;
    }

    /**
     * Every cell is written as text (inlineStr), which spreadsheets never run as a formula.
     *
     * @param array<int, array<int, string>> $rows
     */
    private function buildSheetXml(array $rows): string
    {
        $xmlRows = '';
        foreach ($rows as $index => $row) {
            $r = $index + 1;
            $xmlRows .= '<row r="' . $r . '">';
            foreach ($row as $colIndex => $cell) {
                $col = $this->columnName($colIndex + 1);
                $value = htmlspecialchars($cell, ENT_XML1 | ENT_QUOTES | ENT_SUBSTITUTE | ENT_DISALLOWED, 'UTF-8');
                $xmlRows .= '<c r="' . $col . $r . '" t="inlineStr"><is><t>' . $value . '</t></is></c>';
            }
            $xmlRows .= '</row>';
        }

        return '<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>' . $xmlRows . '</sheetData>
</worksheet>';
    }

    private function columnName(int $index): string
    {
        $name = '';
        while ($index > 0) {
            $index--;
            $name = chr(($index % 26) + 65) . $name;
            $index = intdiv($index, 26);
        }

        return $name;
    }
}
