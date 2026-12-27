#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

const USAGE = <<<TEXT
Cybokron Forbidden Content Checker keys

Usage:
  php bin/keys.php webhook-secret    Shows the secret that receivers need to check webhooks

TEXT;

try {
    switch ($argv[1] ?? '') {
        case 'webhook-secret':
            echo (new ForbiddenChecker\App(ForbiddenChecker\Config::load()))->webhookSecret() . PHP_EOL;
            break;
        default:
            echo USAGE;
            exit(1);
    }
} catch (Throwable $e) {
    fwrite(STDERR, '[ERROR] ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
