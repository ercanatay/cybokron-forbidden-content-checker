<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Export\ReportExporter;
use PDO;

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

        $this->testFormulasAreText($pdo, $exporter);
        $this->testSuppressedMatchesAreCounted($pdo, $exporter);
    }

    private function testFormulasAreText(PDO $pdo, ReportExporter $exporter): void
    {
        $pdo->exec("INSERT INTO scan_jobs (id, created_by, status, target_count, keywords_json, exclude_keywords_json, options_json, created_at, updated_at)
            VALUES (2, 1, 'completed', 1, '[]', '[]', '{}', '', '')");
        $pdo->exec("INSERT INTO scan_results (id, scan_job_id, target, status, error_message, fetch_details_json, created_at) VALUES (3, 2, '@target', 'partial', '+error', '[]', '')");
        $titles = ['=HYPERLINK("http://evil.example","x")', '+1+cmd|x', '-2+3', '@SUM(1)', "\t=1", "\r=1", "\n=1", '-12.5', '+90', 'plain = text'];
        $insert = $pdo->prepare("INSERT INTO scan_matches (scan_result_id, keyword, title, url, source, severity, created_at) VALUES (3, '=keyword', ?, '-url', 's', 7, '')");
        foreach ($titles as $title) {
            $insert->execute([$title]);
        }

        $rows = $this->csv($exporter->export(2, 'csv')['path']);
        $this->assertSame(
            ["'" . $titles[0], "'+1+cmd|x", "'-2+3", "'@SUM(1)", "'\t=1", "'\r=1", "'\n=1", '-12.5', '+90', 'plain = text'],
            array_column($rows, 'title'),
            'A cell must not start like a formula; numbers stay numbers.'
        );
        $this->assertSame(["'@target", "'+error", "'=keyword", "'-url", '7'], [$rows[0]['target'], $rows[0]['error_message'], $rows[0]['keyword'], $rows[0]['url'], $rows[0]['severity']]);

        $zip = new \ZipArchive();
        $zip->open($exporter->export(2, 'xlsx')['path']);
        $sheet = (string) $zip->getFromName('xl/worksheets/sheet1.xml');
        $this->assertTrue(str_contains($sheet, '=HYPERLINK') && !str_contains($sheet, '<f>') && preg_match('/<c (?![^>]*t="inlineStr")/', $sheet) === 0, 'XLSX cells are text without a prefix.');
    }

    private function testSuppressedMatchesAreCounted(PDO $pdo, ReportExporter $exporter): void
    {
        $pdo->exec("INSERT INTO scan_matches (scan_result_id, keyword, title, url, source, severity, is_suppressed, created_at)
            VALUES (2, 'casino', 'Hidden title', 'u', 's', 1, 1, '')");

        $csv = $this->csv($exporter->export(1, 'csv')['path']);
        $this->assertSame([['a.example', '0'], ['clean.example', '1']], array_map(static fn (array $row): array => [$row['target'], $row['suppressed_matches']], $csv));
        $this->assertSame('suppressed_matches', array_key_last($csv[0]), 'Earlier columns keep their place.');
        $this->assertSame('', $csv[1]['title'], 'A hidden match is no finding.');

        $json = json_decode((string) file_get_contents($exporter->export(1, 'json')['path']), true);
        $this->assertSame([2, 'Hidden title'], [count($json['rows']), $json['suppressed'][0]['title']]);
        $pdf = (string) file_get_contents($exporter->export(1, 'pdf')['path']);
        $this->assertTrue(str_contains($pdf, 'Match Rows: 1)') && str_contains($pdf, '(Hidden by suppression rules: 1)'));
    }

    /** @return array<int, array<string, string>> */
    private function csv(string $path): array
    {
        $handle = fopen($path, 'rb');
        fread($handle, 3);
        $header = fgetcsv($handle, null, ',', '"', '');
        $rows = [];
        while (($row = fgetcsv($handle, null, ',', '"', '')) !== false) {
            $rows[] = array_combine($header, $row);
        }
        fclose($handle);

        return $rows;
    }
}
