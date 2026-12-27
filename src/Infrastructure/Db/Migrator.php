<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Db;

use ForbiddenChecker\Infrastructure\Security\Credentials;
use ForbiddenChecker\Support\ConfigurationException;
use PDO;

final class Migrator
{
    /** Columns added after the first release of a table; schema.sql cannot add them to existing ones. */
    private const ADDED_COLUMNS = [
        'scan_jobs' => [
            'attempts' => 'INTEGER NOT NULL DEFAULT 0',
            'suppressed_count' => 'INTEGER NOT NULL DEFAULT 0',
        ],
        'users' => [
            'is_active' => 'INTEGER NOT NULL DEFAULT 1',
            // Time step of the last accepted MFA code; a code works once.
            'mfa_last_slice' => 'INTEGER NULL',
        ],
    ];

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
        $this->addColumns();

        $this->pdo->exec("INSERT OR IGNORE INTO migration_versions (version, applied_at) VALUES ('v3-initial', datetime('now'))");

        // Earlier versions stored session identifiers as they are.
        $this->once('v3-session-hash', "UPDATE sessions SET session_id = 'legacy-' || id, revoked_at = COALESCE(revoked_at, datetime('now'))");

        $roles = ['admin', 'analyst', 'viewer'];
        $stmt = $this->pdo->prepare('INSERT OR IGNORE INTO roles (name) VALUES (:name)');
        foreach ($roles as $role) {
            $stmt->execute([':name' => $role]);
        }

        $this->seedFirstAdmin();
    }

    private function addColumns(): void
    {
        if ($this->missingColumns() === []) {
            return;
        }

        // Another process may be doing the same; look again once the write lock is held.
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            foreach ($this->missingColumns() as $statement) {
                $this->pdo->exec($statement);
            }
            $this->pdo->exec('COMMIT');
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
    }

    private function once(string $version, string $statement): void
    {
        $applied = $this->pdo->prepare("INSERT OR IGNORE INTO migration_versions (version, applied_at) VALUES (:version, datetime('now'))");
        $applied->execute([':version' => $version]);
        if ($applied->rowCount() === 1) {
            $this->pdo->exec($statement);
        }
    }

    /**
     * @return array<int, string> ALTER TABLE statements
     */
    private function missingColumns(): array
    {
        $statements = [];
        foreach (self::ADDED_COLUMNS as $table => $columns) {
            $existing = array_column($this->pdo->query('PRAGMA table_info(' . $table . ')')->fetchAll(), 'name');
            foreach (array_diff_key($columns, array_flip($existing)) as $column => $definition) {
                $statements[] = 'ALTER TABLE ' . $table . ' ADD COLUMN ' . $column . ' ' . $definition;
            }
        }

        return $statements;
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
