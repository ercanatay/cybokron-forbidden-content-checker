<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;
use ForbiddenChecker\Infrastructure\Export\ReportExporter;
use ForbiddenChecker\Infrastructure\Export\SignedPdf;
use ForbiddenChecker\Infrastructure\Security\ReportSigner;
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

        $signer = new ReportSigner($dir . '/keys/key.pem');
        $exporter = new ReportExporter($pdo, $dir, $signer);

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
        $this->testPdfSignature($pdo, $exporter, $signer, $dir);
        $this->testDetachedSignature($pdo, $exporter, $signer, $dir);
        $this->testFormulasAreText($pdo, $exporter);
        $this->testSuppressedMatchesAreCounted($pdo, $exporter);
    }

    private function testPdfSignature(PDO $pdo, ReportExporter $exporter, ReportSigner $signer, string $dir): void
    {
        $file = $exporter->export(1, 'pdf')['path'];
        $pdf = (string) file_get_contents($file);
        $certificate = (string) $signer->certificate();
        $findings = (string) SignedPdf::verify($pdf, $certificate);
        $this->assertSame((string) file_get_contents($exporter->export(1, 'json')['path']), $findings, 'The signature covers every finding.');
        $this->assertTrue(str_contains($pdf, '(' . hash('sha256', $findings) . ')') && str_contains($pdf, '(' . ReportSigner::fingerprint($certificate) . ')'));

        // Whatever is changed, removed or added, the report is no longer valid.
        $stream = (int) strpos($pdf, 'stream', (int) strpos($pdf, '/EmbeddedFile')) + 20;
        $start = (int) strpos($pdf, '/Contents <') + 11;
        foreach ([
            'number of matches' => str_replace('Match Rows: 1)', 'Match Rows: 0)', $pdf),
            'attached findings' => substr_replace($pdf, chr(ord($pdf[$stream]) ^ 1), $stream, 1),
            'signature' => substr_replace($pdf, str_repeat('0', 200), $start + 1000, 200),
            'no signature' => substr_replace($pdf, str_repeat('0', 8192), $start, 8192),
            'text behind the end' => $pdf . "\n",
            'later version of the document' => $pdf . "\n4 0 obj << /Length 0 >> stream\n\nendstream endobj\n%%EOF",
            'cut off' => substr($pdf, 0, -1),
            'signed range' => (string) preg_replace('/ByteRange \[0 (\d+)/', 'ByteRange [1 $1', $pdf),
            'second signature' => str_replace('/F 132 >>', '/F 132 /ByteRange [0 1 2 3] /Contents <00> >>', $pdf),
            'empty file' => '',
        ] as $name => $changed) {
            $this->assertTrue($changed !== $pdf && SignedPdf::verify($changed, $certificate) === null, 'Changed: ' . $name);
        }

        // Another finding is another report, and the same data signed by somebody else is a forgery.
        $pdo->exec("UPDATE scan_matches SET title = 'Harmless' WHERE id = 1");
        $this->assertTrue(!str_contains((string) file_get_contents($exporter->export(1, 'pdf')['path']), hash('sha256', $findings)));
        $forged = (string) file_get_contents((new ReportExporter($pdo, $dir, new ReportSigner($dir . '/other/key.pem')))->export(1, 'pdf')['path']);
        $this->assertSame(null, SignedPdf::verify($forged, $certificate), 'The certificate inside the report proves nothing.');
        $this->assertTrue(SignedPdf::verify($forged, (string) (new ReportSigner($dir . '/other/key.pem'))->certificate()) !== null);

        // The key stays the same, is private, and is never replaced silently.
        $key = $dir . '/keys/key.pem';
        $this->assertSame([$certificate, 0], [(new ReportSigner($key))->certificateOrCreate(), fileperms($key) & 0007]);
        $this->assertTrue(!str_contains($certificate, 'PRIVATE'));
        $this->assertSame(null, (new ReportSigner($dir . '/none/key.pem'))->certificate(), 'Asking for the certificate creates nothing.');
        $this->assertTrue(!is_dir($dir . '/none'));
        file_put_contents($dir . '/broken.pem', 'x');
        try {
            (new ReportSigner($dir . '/broken.pem'))->sign('x');
            $error = '';
        } catch (\RuntimeException $e) {
            $error = $e->getMessage();
        }
        $this->assertTrue(str_contains($error, 'cannot be read') && file_get_contents($dir . '/broken.pem') === 'x');

        $this->testVerificationCommand($pdf, $certificate, $findings, $dir);
        $this->testOtherSoftwareAcceptsTheSignature($dir);
    }

    private function testVerificationCommand(string $pdf, string $certificate, string $findings, string $dir): void
    {
        file_put_contents($dir . '/genuine.pdf', $pdf);
        file_put_contents($dir . '/changed.pdf', str_replace('Match Rows: 1)', 'Match Rows: 0)', $pdf));
        file_put_contents($dir . '/certificate.pem', $certificate);
        file_put_contents($dir . '/public.pem', (openssl_pkey_get_details(openssl_pkey_get_public($certificate)) ?: [])['key']);
        $verify = $this->verify(...);

        foreach (['certificate.pem', 'public.pem'] as $key) {
            [$code, $output] = $verify($dir . '/genuine.pdf', '--key', $dir . '/' . $key);
            $this->assertTrue($code === 0 && str_contains($output, 'VALID: scan #1, status completed') && str_contains($output, '1 findings'), $output);
        }
        $this->assertSame(0, $verify($dir . '/genuine.pdf', '--key', $dir . '/public.pem', '--data', $dir . '/findings.json')[0]);
        $this->assertSame($findings, file_get_contents($dir . '/findings.json'));
        $this->assertSame(2, $verify($dir . '/genuine.pdf', '--key', $dir . '/public.pem', '--data', $dir . '/findings.json')[0], 'Existing files are kept.');
        [$code, $output] = $verify($dir . '/changed.pdf', '--key', $dir . '/public.pem');
        $this->assertTrue($code === 1 && str_starts_with($output, 'NOT VALID'), $output);
        foreach ([[], [$dir . '/genuine.pdf', '--key'], [$dir . '/genuine.pdf', '--key', $dir . '/missing.pem'], [$dir . '/genuine.pdf', '--key', $dir . '/broken.pem']] as $arguments) {
            $this->assertSame(2, $verify(...$arguments)[0]);
        }
    }

    /** @return array{0: int, 1: string} Exit code and output of bin/verify-report.php */
    private function verify(string ...$arguments): array
    {
        // Without FCC_APP_SECRET, as on the computer of somebody who received the report.
        return $this->command(PHP_BINARY, dirname(__DIR__) . '/bin/verify-report.php', ...$arguments);
    }

    /** @return array{0: int, 1: string} */
    private function command(string ...$command): array
    {
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['PATH' => (string) getenv('PATH')]);
        $output = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);

        return [proc_close($process), $output];
    }

    /** CSV, JSON and XLSX have their signature in a separate file. */
    private function testDetachedSignature(PDO $pdo, ReportExporter $exporter, ReportSigner $signer, string $dir): void
    {
        $certificate = (string) $signer->certificate();
        $other = (string) (new ReportSigner($dir . '/other/key.pem'))->certificate();
        file_put_contents($dir . '/other.pem', $other);
        $openssl = trim((string) shell_exec('command -v openssl'));

        foreach (['csv', 'json', 'xlsx'] as $format) {
            $report = (string) file_get_contents($exporter->export(1, $format)['path']);
            $signature = $exporter->sign($report);
            $this->assertTrue(ReportSigner::verify($report, $signature, $certificate) && !ReportSigner::verify($report, $signature, $other), $format);

            $file = $dir . '/received.' . $format;
            file_put_contents($file, $report);
            file_put_contents($file . '.sig', $signature);
            file_put_contents($dir . '/header.txt', base64_encode($signature) . "\n");
            $changed = $dir . '/changed.' . $format;
            $byte = intdiv(strlen($report), 2);
            file_put_contents($changed, substr_replace($report, chr(ord($report[$byte]) ^ 1), $byte, 1));
            $longer = $dir . '/longer.' . $format;
            file_put_contents($longer, $report . "\n");

            foreach (['certificate.pem', 'public.pem'] as $key) {
                [$code, $output] = $this->verify($file, '--key', $dir . '/' . $key);
                $this->assertTrue($code === 0 && str_starts_with($output, 'VALID: received.' . $format . ' is unchanged, SHA-256 ' . hash('sha256', $report)), $output);
            }
            $this->assertSame(0, $this->verify($file, '--signature', $dir . '/header.txt', '--key', $dir . '/public.pem')[0], 'The value of the header is accepted.');
            foreach ([[$changed, 'certificate.pem'], [$longer, 'certificate.pem'], [$file, 'other.pem']] as [$path, $key]) {
                [$code, $output] = $this->verify($path, '--signature', $file . '.sig', '--key', $dir . '/' . $key);
                $this->assertTrue($code === 1 && str_starts_with($output, 'NOT VALID'), basename($path) . ', ' . $key . ': ' . $output);
            }

            // The command in docs/SECURITY.md, for people without PHP.
            if ($openssl !== '') {
                foreach ([[$file, 'certificate.pem', true], [$changed, 'certificate.pem', false], [$file, 'other.pem', false]] as [$path, $key, $genuine]) {
                    [$code, $output] = $this->command($openssl, 'cms', '-verify', '-binary', '-inform', 'DER', '-in', $file . '.sig', '-content', $path, '-nointern', '-certfile', $dir . '/' . $key, '-noverify', '-out', '/dev/null');
                    $this->assertSame($genuine, $code === 0, $output);
                }
            }
        }

        // Nothing that is no signature passes, and what cannot be checked is not called valid.
        file_put_contents($dir . '/empty.sig', '');
        file_put_contents($dir . '/text.sig', 'not Base64!');
        foreach (['empty.sig', 'text.sig'] as $broken) {
            $this->assertSame(1, $this->verify($dir . '/received.csv', '--signature', $dir . '/' . $broken, '--key', $dir . '/public.pem')[0], $broken);
        }
        $this->assertSame(2, $this->verify($dir . '/changed.csv', '--key', $dir . '/public.pem')[0], 'Without a signature nothing can be said.');
        $this->assertSame(2, $this->verify($dir . '/received.csv', '--key', $dir . '/public.pem', '--data', $dir . '/new.json')[0]);
        $this->assertSame(2, $this->verify($dir . '/genuine.pdf', '--key', $dir . '/public.pem', '--signature', $dir . '/received.csv.sig')[0]);

        // A signature that is fetched later belongs to the same bytes.
        $zip = new \ZipArchive();
        $zip->open($exporter->export(1, 'xlsx')['path']);
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $this->assertSame('1980-01-01', date('Y-m-d', $zip->statIndex($i)['mtime']), 'The time of the download must not be part of the file.');
        }
        $this->assertSame([], glob($dir . '/scan-*.*.*') ?: [], 'No temporary file is left.');
    }

    /** Poppler, if it is installed. */
    private function testOtherSoftwareAcceptsTheSignature(string $dir): void
    {
        if ((string) shell_exec('command -v pdfsig') === '') {
            return;
        }
        $output = (string) shell_exec('LC_ALL=C pdfsig -nocert ' . escapeshellarg($dir . '/genuine.pdf') . ' 2>&1');
        $this->assertTrue(str_contains($output, 'Signature is Valid') && str_contains($output, 'Total document signed'), $output);
        $output = (string) shell_exec('LC_ALL=C pdfsig -nocert ' . escapeshellarg($dir . '/changed.pdf') . ' 2>&1');
        $this->assertTrue(str_contains($output, 'Digest Mismatch'), $output);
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
