<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Export\ReportExporter;

final class ReportExporterTest extends TestCase
{
    public function run(): void
    {
        $dir = $this->tmpDir() . '/reports';
        mkdir($dir);
        $pdo = (new Database($dir . '/reports.sqlite'))->pdo();
        (new Migrator($pdo, dirname(__DIR__) . '/database/schema.sql'))->migrate();

        $title = "Casino \\\"bonus\", <b>&\x0B";
        $pdo->exec("INSERT INTO scan_jobs (id, created_by, status, target_count, keywords_json, exclude_keywords_json, options_json, created_at, updated_at)
            VALUES (1, 1, 'completed', 2, '[]', '[]', '{}', datetime('now'), datetime('now'))");
        $pdo->exec("INSERT INTO scan_results (id, scan_job_id, target, status, fetch_details_json, created_at)
            VALUES (1, 1, 'a.example', 'completed', '[]', datetime('now')), (2, 1, 'clean.example', 'completed', '[]', datetime('now'))");
        $pdo->prepare("INSERT INTO scan_matches (scan_result_id, keyword, title, url, source, severity, created_at)
            VALUES (1, 'casino', ?, 'https://a.example/x', 'generic_html', 75, datetime('now'))")->execute([$title]);

        $exporter = new ReportExporter($pdo, $dir, 'secret');

        $handle = fopen($exporter->export(1, 'csv')['path'], 'rb');
        fgetcsv($handle, null, ',', '"', '');
        $row = fgetcsv($handle, null, ',', '"', '');
        fclose($handle);
        $this->assertSame($title, $row[7], 'CSV should round-trip backslashes and quotes (RFC 4180).');

        $json = json_decode((string) file_get_contents($exporter->export(1, 'json')['path']), true);
        $this->assertSame($title, $json['rows'][0]['title']);

        $zip = new \ZipArchive();
        $this->assertSame(true, $zip->open($exporter->export(1, 'xlsx')['path']));
        $sheet = simplexml_load_string((string) $zip->getFromName('xl/worksheets/sheet1.xml'));
        $this->assertTrue($sheet !== false, 'XLSX sheet must stay well-formed with control characters in titles.');
        $this->assertSame(3, count($sheet->sheetData->row));

        $pdf = (string) file_get_contents($exporter->export(1, 'pdf')['path']);
        $this->assertTrue(str_starts_with($pdf, '%PDF-') && str_contains($pdf, 'Match Rows: 1)'), 'Clean targets must not count as matches.');
        $summary = json_encode(['scan_job_id' => 1, 'status' => 'completed', 'targets' => 2, 'finished_at' => null, 'match_rows' => 1]);
        $this->assertTrue(str_contains($pdf, hash_hmac('sha256', (string) $summary, 'secret')), 'PDF signature should cover the summary.');
    }
}
