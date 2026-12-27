<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Db;

use ForbiddenChecker\Infrastructure\Security\Credentials;
use ForbiddenChecker\Support\ConfigurationException;
use PDO;

final class Migrator
{
    public function __construct(private readonly PDO $pdo, private readonly string $schemaPath)
    {
    }

    public function migrate(): void
    {
        $sql = file_get_contents($this->schemaPath);
        if ($sql === false) {
            throw new \RuntimeException('Unable to read schema file: ' . $this->schemaPath);
        }

        $this->pdo->exec($sql);

        $this->pdo->exec("INSERT OR IGNORE INTO migration_versions (version, applied_at) VALUES ('v3-initial', datetime('now'))");

        $roles = ['admin', 'analyst', 'viewer'];
        $stmt = $this->pdo->prepare('INSERT OR IGNORE INTO roles (name) VALUES (:name)');
        foreach ($roles as $role) {
            $stmt->execute([':name' => $role]);
        }

        $this->seedFirstAdmin();
    }

    /**
     * Creates the administrator of a new installation. An installation that has accounts is left
     * alone: a changed or missing setting must not bring an administrator back.
     */
    private function seedFirstAdmin(): void
    {
        if ((int) $this->pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) {
            return;
        }

        // AuthService::login() looks users up by lower-cased email.
        $email = mb_strtolower(trim(getenv('FCC_ADMIN_EMAIL') ?: 'admin@example.com'), 'UTF-8');
        $password = (string) getenv('FCC_ADMIN_PASSWORD');
        $problem = $password === '' ? 'is not set' : Credentials::passwordProblem($password);
        if ($problem !== null) {
            throw new ConfigurationException('FCC_ADMIN_PASSWORD ' . $problem . '. It is needed to create the first administrator.');
        }

        // Parallel first requests: the unique email lets one of them win.
        $insertUser = $this->pdo->prepare(
            'INSERT OR IGNORE INTO users (email, password_hash, display_name, locale, mfa_enabled, mfa_secret, created_at, updated_at)
             VALUES (:email, :password_hash, :display_name, :locale, 0, NULL, datetime(\'now\'), datetime(\'now\'))'
        );
        $insertUser->execute([
            ':email' => $email,
            ':password_hash' => Credentials::hashPassword($password),
            ':display_name' => 'Administrator',
            ':locale' => getenv('FCC_DEFAULT_LOCALE') ?: 'en-US',
        ]);

        $this->pdo->prepare(
            "INSERT OR IGNORE INTO user_roles (user_id, role_id)
             SELECT u.id, r.id FROM users u, roles r WHERE u.email = :email AND r.name = 'admin'"
        )->execute([':email' => $email]);
    }
}
