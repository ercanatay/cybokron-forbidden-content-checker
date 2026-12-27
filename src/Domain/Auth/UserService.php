<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Auth;

use ForbiddenChecker\Infrastructure\Security\Credentials;
use PDO;

/**
 * Account administration for bin/user.php. There is no web interface for it.
 */
final class UserService
{
    private const ROLES = ['admin', 'analyst', 'viewer'];

    public function __construct(private readonly PDO $pdo, private readonly AuthService $authService)
    {
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listUsers(): array
    {
        return $this->pdo->query(
            "SELECT u.id, u.email, u.is_active, u.mfa_enabled, COALESCE(GROUP_CONCAT(r.name, ','), '') AS roles
             FROM users u
             LEFT JOIN user_roles ur ON ur.user_id = u.id
             LEFT JOIN roles r ON r.id = ur.role_id
             GROUP BY u.id
             ORDER BY u.id"
        )->fetchAll();
    }

    public function create(string $email, string $role, string $password): int
    {
        $email = $this->normalizeEmail($email);
        if ($email === '' || strlen($email) > 254) {
            throw new \RuntimeException('A valid email address is required.');
        }
        $this->assertRole($role);
        $this->assertPassword($password);

        $this->pdo->beginTransaction();
        try {
            $this->pdo->prepare(
                "INSERT INTO users (email, password_hash, display_name, locale, created_at, updated_at)
                 VALUES (:email, :hash, :name, 'en-US', datetime('now'), datetime('now'))"
            )->execute([':email' => $email, ':hash' => Credentials::hashPassword($password), ':name' => $email]);
            $userId = (int) $this->pdo->lastInsertId();
            $this->assignRole($userId, $role);
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw new \RuntimeException('The account could not be created. Does it exist already?', 0, $e);
        }
        $this->authService->audit($userId, 'user.created', ['role' => $role, 'via' => 'cli']);

        return $userId;
    }

    /** Ends every session and token of the account as well: the old password may have been known. */
    public function setPassword(string $email, string $password): void
    {
        $this->assertPassword($password);
        $userId = $this->userId($email);
        $this->pdo->prepare("UPDATE users SET password_hash = :hash, updated_at = datetime('now') WHERE id = :id")
            ->execute([':hash' => Credentials::hashPassword($password), ':id' => $userId]);
        $this->revokeAccess($userId);
        $this->authService->audit($userId, 'user.password.changed', ['via' => 'cli']);
    }

    public function setRole(string $email, string $role): void
    {
        $this->assertRole($role);
        $userId = $this->userId($email);
        $this->pdo->beginTransaction();
        $this->pdo->prepare('DELETE FROM user_roles WHERE user_id = :id')->execute([':id' => $userId]);
        $this->assignRole($userId, $role);
        $this->pdo->commit();
        $this->authService->audit($userId, 'user.role.changed', ['role' => $role, 'via' => 'cli']);
    }

    public function setActive(string $email, bool $active): void
    {
        $userId = $this->userId($email);
        $this->pdo->prepare("UPDATE users SET is_active = :active, updated_at = datetime('now') WHERE id = :id")
            ->execute([':active' => (int) $active, ':id' => $userId]);
        $this->authService->audit($userId, $active ? 'user.enabled' : 'user.disabled', ['via' => 'cli']);
    }

    /**
     * Turns MFA on after the authenticator app has proven that it knows the secret.
     */
    public function enableMfa(string $email, string $secret, string $code): void
    {
        $userId = $this->userId($email);
        $slice = (new TotpService())->matchingSlice($secret, $code);
        if ($slice === null) {
            throw new \RuntimeException('The code does not match. MFA was not changed.');
        }
        $this->pdo->prepare("UPDATE users SET mfa_enabled = 1, mfa_secret = :secret, mfa_last_slice = :slice, updated_at = datetime('now') WHERE id = :id")
            ->execute([':secret' => $secret, ':slice' => $slice, ':id' => $userId]);
        $this->authService->audit($userId, 'user.mfa.enabled', ['via' => 'cli']);
    }

    /** Also the way back for somebody who lost the authenticator app. */
    public function disableMfa(string $email): void
    {
        $userId = $this->userId($email);
        $this->pdo->prepare("UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_last_slice = NULL, updated_at = datetime('now') WHERE id = :id")
            ->execute([':id' => $userId]);
        $this->authService->audit($userId, 'user.mfa.disabled', ['via' => 'cli']);
    }

    /** Signs the account out everywhere. */
    public function revoke(string $email): void
    {
        $userId = $this->userId($email);
        $this->revokeAccess($userId);
        $this->authService->audit($userId, 'user.access.revoked', ['via' => 'cli']);
    }

    private function revokeAccess(int $userId): void
    {
        foreach (['sessions', 'api_tokens'] as $table) {
            $this->pdo->prepare("UPDATE $table SET revoked_at = datetime('now') WHERE user_id = :id AND revoked_at IS NULL")
                ->execute([':id' => $userId]);
        }
    }

    private function assignRole(int $userId, string $role): void
    {
        $this->pdo->prepare('INSERT INTO user_roles (user_id, role_id) SELECT :id, id FROM roles WHERE name = :role')
            ->execute([':id' => $userId, ':role' => $role]);
    }

    private function userId(string $email): int
    {
        $stmt = $this->pdo->prepare('SELECT id FROM users WHERE email = :email');
        $stmt->execute([':email' => $this->normalizeEmail($email)]);
        $id = $stmt->fetchAll(PDO::FETCH_COLUMN)[0] ?? null;
        if ($id === null) {
            throw new \RuntimeException('No account with this email address.');
        }

        return (int) $id;
    }

    /** AuthService::login() looks users up by lower-cased email. */
    private function normalizeEmail(string $email): string
    {
        return mb_strtolower(trim($email), 'UTF-8');
    }

    private function assertRole(string $role): void
    {
        if (!in_array($role, self::ROLES, true)) {
            throw new \RuntimeException('Unknown role. Use one of: ' . implode(', ', self::ROLES));
        }
    }

    private function assertPassword(string $password): void
    {
        $problem = Credentials::passwordProblem($password);
        if ($problem !== null) {
            throw new \RuntimeException('The password ' . $problem . '.');
        }
    }
}
