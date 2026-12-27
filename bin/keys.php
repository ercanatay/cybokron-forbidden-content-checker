#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

const USAGE = <<<TEXT
Cybokron Forbidden Content Checker keys

Usage:
  php bin/keys.php webhook-secret       Shows the secret that receivers need to check webhooks
  php bin/keys.php report-certificate   Shows the certificate that others need to check PDF reports

TEXT;

try {
    $command = $argv[1] ?? '';
    switch ($command) {
        case 'webhook-secret':
        case 'report-certificate':
            $app = new ForbiddenChecker\App(ForbiddenChecker\Config::load());
            echo rtrim($command === 'webhook-secret' ? $app->webhookSecret() : $app->reportSigner()->certificateOrCreate()) . PHP_EOL;
            break;
        default:
            echo USAGE;
            exit(1);
    }
} catch (Throwable $e) {
    fwrite(STDERR, '[ERROR] ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
