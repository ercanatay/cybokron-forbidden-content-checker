#!/usr/bin/env php
<?php

declare(strict_types=1);

use ForbiddenChecker\Config;
use ForbiddenChecker\Infrastructure\Export\SignedPdf;
use ForbiddenChecker\Infrastructure\Security\ReportSigner;

require_once dirname(__DIR__) . '/src/bootstrap.php';

const USAGE = <<<TEXT
Checks the signature of a PDF report of Cybokron Forbidden Content Checker

Usage:
  php bin/verify-report.php <report.pdf> [--key <certificate.pem>] [--data <findings.json>]

  --key    Certificate or public key of the installation that made the report.
           Without it, the report must be from this installation.
  --data   Writes the signed findings to a new file.

Exit code: 0 the report is genuine and unchanged, 1 it is not, 2 it could not be checked.
Works on a computer without configuration and database if --key is given.

TEXT;

$options = [];
$files = [];
for ($i = 1; $i < $argc; $i++) {
    if (in_array($argv[$i], ['--key', '--data'], true)) {
        $options[$argv[$i]] = $argv[++$i] ?? '';
    } else {
        $files[] = $argv[$i];
    }
}
if (count($files) !== 1 || str_starts_with($files[0], '-') || in_array('', $options, true)) {
    fwrite(STDERR, USAGE);
    exit(2);
}

try {
    $read = static function (string $file): string {
        $content = @file_get_contents($file);
        if ($content === false) {
            throw new RuntimeException('Cannot read ' . $file);
        }
        return $content;
    };
    $trusted = isset($options['--key'])
        ? $read($options['--key'])
        : (new ReportSigner((string) Config::load()['report_key_file']))->certificate();
    if ($trusted === null) {
        throw new RuntimeException('This installation has not signed a report yet. Name the certificate with --key.');
    }

    $findings = SignedPdf::verify($read($files[0]), $trusted);
    if ($findings === null) {
        echo 'NOT VALID: the report was changed, or it was not signed with this key.' . PHP_EOL;
        exit(1);
    }

    $data = json_decode($findings, true);
    printf(
        "VALID: scan #%d, status %s, finished %s, %d findings, %d hidden by suppression rules\n",
        $data['job']['id'],
        $data['job']['status'],
        $data['job']['finished_at'] ?? '-',
        count(array_filter($data['rows'], static fn (array $row): bool => $row['keyword'] !== null)),
        count($data['suppressed'])
    );
    if (isset($options['--data'])) {
        $handle = @fopen($options['--data'], 'x');
        if ($handle === false || fwrite($handle, $findings) !== strlen($findings)) {
            throw new RuntimeException('Cannot create ' . $options['--data']);
        }
        echo 'Findings written to ' . $options['--data'] . PHP_EOL;
    }
} catch (Throwable $e) {
    fwrite(STDERR, '[ERROR] ' . $e->getMessage() . PHP_EOL);
    exit(2);
}
