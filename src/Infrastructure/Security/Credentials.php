<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

/**
 * Rules for the application secret and for passwords. Earlier versions shipped with working
 * example values; everybody knows them, so they count as "not set".
 */
final class Credentials
{
    public const MIN_PASSWORD_LENGTH = 12;

    private const PUBLISHED_SECRETS = ['change-me-in-production', 'change-me', 'changeme'];
    private const PUBLISHED_PASSWORDS = ['admin123!ChangeNow'];

    public static function isUsableSecret(string $secret): bool
    {
        return trim($secret) !== '' && !in_array(strtolower(trim($secret)), self::PUBLISHED_SECRETS, true);
    }

    public static function isPublishedPassword(string $password): bool
    {
        return in_array($password, self::PUBLISHED_PASSWORDS, true);
    }

    /**
     * @return string|null Reason why the password cannot be used
     */
    public static function passwordProblem(string $password): ?string
    {
        if (self::isPublishedPassword($password)) {
            return 'is a published example value';
        }

        return mb_strlen($password, 'UTF-8') < self::MIN_PASSWORD_LENGTH
            ? 'must have at least ' . self::MIN_PASSWORD_LENGTH . ' characters'
            : null;
    }

    public static function hashPassword(string $password): string
    {
        $hash = password_hash($password, defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT);
        if (!is_string($hash) || $hash === '') {
            throw new \RuntimeException('Unable to generate password hash.');
        }

        return $hash;
    }
}
