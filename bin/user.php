#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/src/bootstrap.php';

const USAGE = <<<TEXT
Cybokron Forbidden Content Checker accounts

Usage:
  php bin/user.php list
  php bin/user.php create <email> <admin|analyst|viewer>
  php bin/user.php password <email>        Changes the password, ends all sessions and tokens
  php bin/user.php role <email> <admin|analyst|viewer>
  php bin/user.php revoke <email>          Ends all sessions and tokens
  php bin/user.php disable|enable <email>
  php bin/user.php mfa <email> <on|off>    Shows the secret for an authenticator app and asks for a code
  php bin/user.php tokens                  Lists API tokens
  php bin/user.php revoke-token <id>

Passwords are read from the terminal or from standard input, never from an argument.

TEXT;

/** Without echo on a terminal; one line per prompt when standard input is a pipe. */
function prompt_secret(string $label): string
{
    $terminal = stream_isatty(STDIN);
    if ($terminal) {
        fwrite(STDERR, $label . ': ');
        shell_exec('stty -echo');
    }
    $value = rtrim((string) fgets(STDIN), "\r\n");
    if ($terminal) {
        shell_exec('stty echo');
        fwrite(STDERR, PHP_EOL);
    }

    return $value;
}

function prompt_password(): string
{
    $password = prompt_secret('New password');
    if (stream_isatty(STDIN) && prompt_secret('Repeat password') !== $password) {
        throw new RuntimeException('The passwords differ.');
    }

    return $password;
}

try {
    $app = new ForbiddenChecker\App(ForbiddenChecker\Config::load());
    $users = $app->users();
    $command = $argv[1] ?? '';
    $email = (string) ($argv[2] ?? '');

    switch ($command) {
        case 'list':
            foreach ($users->listUsers() as $user) {
                printf(
                    "[%d] %s role=%s mfa=%s%s\n",
                    $user['id'],
                    $user['email'],
                    $user['roles'] ?: '-',
                    $user['mfa_enabled'] ? 'on' : 'off',
                    $user['is_active'] ? '' : ' disabled'
                );
            }
            break;
        case 'create':
            $role = (string) ($argv[3] ?? '');
            echo 'Created account #' . $users->create($email, $role, prompt_password()) . PHP_EOL;
            break;
        case 'password':
            $users->setPassword($email, prompt_password());
            echo 'Password changed; sessions and tokens ended.' . PHP_EOL;
            break;
        case 'role':
            $users->setRole($email, (string) ($argv[3] ?? ''));
            echo 'Role changed.' . PHP_EOL;
            break;
        case 'revoke':
            $users->revoke($email);
            echo 'Sessions and tokens ended.' . PHP_EOL;
            break;
        case 'disable':
        case 'enable':
            $users->setActive($email, $command === 'enable');
            echo 'Account ' . $command . 'd.' . PHP_EOL;
            break;
        case 'mfa':
            if (($argv[3] ?? '') === 'on') {
                $secret = ForbiddenChecker\Support\Utils::randomBase32Secret(32);
                echo 'Secret: ' . $secret . PHP_EOL;
                echo 'otpauth://totp/' . rawurlencode('Forbidden Content Checker:' . $email) . '?secret=' . $secret . PHP_EOL;
                $users->enableMfa($email, $secret, prompt_secret('Code of the authenticator app'));
                echo 'MFA is on.' . PHP_EOL;
            } elseif (($argv[3] ?? '') === 'off') {
                $users->disableMfa($email);
                echo 'MFA is off.' . PHP_EOL;
            } else {
                echo USAGE;
                exit(1);
            }
            break;
        case 'tokens':
            foreach ($app->auth()->listApiTokens() as $token) {
                printf(
                    "[%d] %s owner=%s scope=\"%s\" expires=%s%s\n",
                    $token['id'],
                    $token['name'],
                    $token['owner'],
                    $token['scope'],
                    $token['expires_at'] ?? 'never',
                    $token['revoked_at'] === null ? '' : ' revoked'
                );
            }
            break;
        case 'revoke-token':
            if (!$app->auth()->revokeApiToken((int) $email, null, null)) {
                throw new RuntimeException('No active token with this number.');
            }
            echo 'Token revoked.' . PHP_EOL;
            break;
        default:
            echo USAGE;
            exit(1);
    }
} catch (Throwable $e) {
    fwrite(STDERR, '[ERROR] ' . $e->getMessage() . PHP_EOL);
    exit(1);
}
