<?php

declare(strict_types=1);

namespace ForbiddenChecker\Domain\Auth;

use ForbiddenChecker\Http\Request;
use ForbiddenChecker\Infrastructure\Audit\AuditLog;
use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Security\Credentials;
use ForbiddenChecker\Infrastructure\Security\LoginThrottle;
use ForbiddenChecker\Infrastructure\Security\SecretBox;
use PDO;

final class AuthService
{
    private const SESSION_USER = 'fcc_user_id';

    private readonly AuditLog $auditLog;
    private readonly LoginThrottle $loginThrottle;
    private readonly SecretBox $mfaBox;
    private ?string $dummyVerifyHash = null;

    public function __construct(
        private readonly PDO $pdo,
        private readonly Logger $logger,
        private readonly TotpService $totpService,
        private readonly string $sessionName,
        private readonly string $appSecret,
        private readonly int $sessionIdleSec = 7200,
        private readonly int $sessionMaxSec = 43200,
        private readonly int $tokenDays = 90,
        private readonly int $tokenMaxDays = 365,
        ?AuditLog $auditLog = null
    ) {
        $this->auditLog = $auditLog ?? new AuditLog($pdo);
        $this->loginThrottle = new LoginThrottle($pdo);
        $this->mfaBox = new SecretBox($appSecret, 'mfa-secret');
    }

    /**
     * A bearer token is an explicit choice: if there is one, a session cookie is not considered.
     *
     * @return array<string, mixed>|null
     */
    public function currentUser(Request $request): ?array
    {
        $token = $request->bearerToken();

        return $token === null ? $this->sessionUser() : $this->tokenUser($token);
    }

    /**
     * The session only names the account. Everything else is read again for every request, so a
     * changed role, a revoked session or a deleted account takes effect at once.
     *
     * @return array<string, mixed>|null
     */
    private function sessionUser(): ?array
    {
        $userId = $_SESSION[self::SESSION_USER] ?? null;
        if (!is_int($userId)) {
            return null;
        }

        $stmt = $this->pdo->prepare(
            "SELECT u.id, u.email, u.display_name, u.locale, u.mfa_enabled, s.id AS session_row,
                    s.last_seen_at < datetime('now', '-60 seconds') AS is_stale
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.session_id = :session_id
               AND s.user_id = :user_id
               AND s.revoked_at IS NULL
               AND s.last_seen_at > datetime('now', :idle)
               AND s.created_at > datetime('now', :max)
               AND u.is_active = 1"
        );
        $stmt->execute([
            ':session_id' => self::sessionKey((string) session_id()),
            ':user_id' => $userId,
            ':idle' => '-' . $this->sessionIdleSec . ' seconds',
            ':max' => '-' . $this->sessionMaxSec . ' seconds',
        ]);
        $row = $stmt->fetchAll()[0] ?? null;
        if ($row === null) {
            $_SESSION = [];

            return null;
        }

        if ((int) $row['is_stale'] === 1) {
            $this->pdo->prepare("UPDATE sessions SET last_seen_at = datetime('now') WHERE id = :id")->execute([':id' => (int) $row['session_row']]);
        }

        // Nothing is written from here on; long requests must not block the others of this session.
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        return $this->describe($row, 'session');
    }

    /**
     * @return array<string, mixed>|null
     */
    private function tokenUser(string $token): ?array
    {
        $stmt = $this->pdo->prepare(
            'SELECT u.id, u.email, u.display_name, u.locale, u.mfa_enabled, t.scope
             FROM api_tokens t
             JOIN users u ON u.id = t.user_id
             WHERE t.token_hash = :token_hash
               AND t.revoked_at IS NULL
               AND (t.expires_at IS NULL OR datetime(t.expires_at) > datetime(\'now\'))
               AND u.is_active = 1
             LIMIT 1'
        );
        $stmt->execute([':token_hash' => hash('sha256', $token . $this->appSecret)]);
        $row = $stmt->fetchAll()[0] ?? null;

        return $row === null ? null : $this->describe($row, 'token') + ['scopes' => TokenScope::known((string) $row['scope'])];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function describe(array $row, string $authType): array
    {
        return [
            'id' => (int) $row['id'],
            'email' => (string) $row['email'],
            'display_name' => (string) $row['display_name'],
            'locale' => (string) $row['locale'],
            'mfa_enabled' => (bool) $row['mfa_enabled'],
            'roles' => $this->rolesForUser((int) $row['id']),
            'auth_type' => $authType,
        ];
    }

    /** What the database knows of a session; the identifier itself would be as good as a password. */
    private static function sessionKey(string $sessionId): string
    {
        return hash('sha256', $sessionId);
    }

    /**
     * @return array<string, mixed>
     * @throws LoginThrottledException after too many attempts, even with the right password
     */
    public function login(string $email, string $password, ?string $otpCode, string $ip, string $userAgent): array
    {
        $email = mb_strtolower(trim($email), 'UTF-8');
        $stmt = $this->pdo->prepare('SELECT * FROM users WHERE email = :email LIMIT 1');
        $stmt->execute([':email' => $email]);
        $user = $stmt->fetchAll()[0] ?? null;

        $network = Request::networkOf($ip);
        $wait = $this->loginThrottle->begin($email, $network, $user !== null && $this->wasUsedFrom((int) $user['id'], $ip));
        if ($wait > 0) {
            // Not audited: refused attempts must not cost anything.
            throw new LoginThrottledException($wait);
        }

        $hashToVerify = $user
            ? (string) $user['password_hash']
            : $this->resolveDummyVerifyHash();
        $verified = password_verify($password, $hashToVerify);
        if ($user && $verified && Credentials::isPublishedPassword($password)) {
            // Accounts seeded by earlier versions may still have it.
            $this->logger->warning('Login refused: the account still has the published example password. Run php bin/user.php password <email>.', ['userId' => (int) $user['id']]);
            $verified = false;
        }

        if (!$user || !$verified || (int) $user['is_active'] !== 1) {
            $this->audit(null, 'auth.login.failed', ['email' => $email, 'ip' => $ip]);
            throw new \RuntimeException('Invalid credentials.');
        }

        if ((int) $user['mfa_enabled'] === 1) {
            if (!$otpCode || !$this->acceptMfaCode($user, $otpCode)) {
                $this->audit((int) $user['id'], 'auth.login.mfa_failed', ['ip' => $ip]);
                throw new \RuntimeException('Invalid MFA code.');
            }
        }

        $this->loginThrottle->succeeded($email, $network);

        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
        session_regenerate_id(true);
        // Drops the CSRF token of the time before the login as well.
        $_SESSION = [self::SESSION_USER => (int) $user['id']];

        $this->persistSession((int) $user['id'], self::sessionKey((string) session_id()), $ip, $userAgent);
        $this->audit((int) $user['id'], 'auth.login.success', ['ip' => $ip]);

        return $this->describe($user, 'session');
    }

    public function logout(?int $userId = null): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
        $sid = (string) session_id();
        if ($sid !== '') {
            $stmt = $this->pdo->prepare('UPDATE sessions SET revoked_at = datetime(\'now\') WHERE session_id = :session_id');
            $stmt->execute([':session_id' => self::sessionKey($sid)]);
        }

        if ($userId !== null) {
            $this->audit($userId, 'auth.logout', []);
        }

        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie($this->sessionName, '', time() - 42000, $params['path'], $params['domain'], (bool) $params['secure'], (bool) $params['httponly']);
        }
        session_destroy();
    }

    /**
     * @return array{id: int, token: string, expiresAt: string}
     * @throws \InvalidArgumentException when the scope is unknown or the expiry is not within the allowed time
     */
    public function issueApiToken(int $userId, string $name, string $scope, ?string $expiresAt): array
    {
        if (!TokenScope::isValid($scope)) {
            throw new \InvalidArgumentException('Unknown token scope.');
        }

        $expiry = time() + $this->tokenDays * 86400;
        if ($expiresAt !== null) {
            $date = date_create_immutable($expiresAt, new \DateTimeZone('UTC'));
            $expiry = $date === false ? 0 : $date->getTimestamp();
            if ($expiry <= time() || $expiry > time() + $this->tokenMaxDays * 86400) {
                throw new \InvalidArgumentException('Token expiry must be a valid future date within ' . $this->tokenMaxDays . ' days.');
            }
        }

        $rawToken = bin2hex(random_bytes(32));
        $hash = hash('sha256', $rawToken . $this->appSecret);

        $stmt = $this->pdo->prepare(
            'INSERT INTO api_tokens (user_id, name, token_hash, scope, expires_at, created_at)
             VALUES (:user_id, :name, :token_hash, :scope, :expires_at, datetime(\'now\'))'
        );
        $stmt->execute([
            ':user_id' => $userId,
            ':name' => $name,
            ':token_hash' => $hash,
            ':scope' => $scope,
            ':expires_at' => gmdate('Y-m-d H:i:s', $expiry),
        ]);
        $tokenId = (int) $this->pdo->lastInsertId();

        $this->audit($userId, 'auth.token.issued', ['id' => $tokenId, 'name' => $name, 'scope' => $scope]);

        return ['id' => $tokenId, 'token' => $rawToken, 'expiresAt' => gmdate('Y-m-d\TH:i:s\Z', $expiry)];
    }

    /**
     * @param int|null $ownerId null: tokens of all accounts
     * @return array<int, array<string, mixed>>
     */
    public function listApiTokens(?int $ownerId = null): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT t.id, u.email AS owner, t.name, t.scope, t.created_at, t.expires_at, t.revoked_at
             FROM api_tokens t
             JOIN users u ON u.id = t.user_id
             WHERE :owner IS NULL OR t.user_id = :owner
             ORDER BY t.id DESC'
        );
        $stmt->bindValue(':owner', $ownerId, $ownerId === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->fetchAll();
    }

    /**
     * @param int|null $ownerId null: any account
     * @return bool false when there is no such active token
     */
    public function revokeApiToken(int $tokenId, ?int $ownerId, ?int $actorId): bool
    {
        $stmt = $this->pdo->prepare(
            "UPDATE api_tokens SET revoked_at = datetime('now')
             WHERE id = :id AND revoked_at IS NULL AND (:owner IS NULL OR user_id = :owner)"
        );
        $stmt->bindValue(':id', $tokenId, PDO::PARAM_INT);
        $stmt->bindValue(':owner', $ownerId, $ownerId === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        $stmt->execute();
        if ($stmt->rowCount() !== 1) {
            return false;
        }

        $this->audit($actorId, 'auth.token.revoked', ['id' => $tokenId]);

        return true;
    }

    /**
     * @return array<int, string>
     */
    public function rolesForUser(int $userId): array
    {
        $stmt = $this->pdo->prepare(
            'SELECT r.name
             FROM roles r
             JOIN user_roles ur ON ur.role_id = r.id
             WHERE ur.user_id = :user_id'
        );
        $stmt->execute([':user_id' => $userId]);

        return array_map(static fn (array $row): string => (string) $row['name'], $stmt->fetchAll());
    }

    /**
     * @param array<string, mixed> $details
     */
    public function audit(?int $userId, string $event, array $details): void
    {
        $this->auditLog->record($userId, $event, $details);
    }

    /** @param int $slice Time step of the code that was used to turn MFA on */
    public function storeMfaSecret(int $userId, #[\SensitiveParameter] string $secret, int $slice): void
    {
        $this->pdo->prepare("UPDATE users SET mfa_enabled = 1, mfa_secret = :secret, mfa_last_slice = :slice, updated_at = datetime('now') WHERE id = :id")
            ->execute([':secret' => $this->mfaBox->seal($secret, 'user:' . $userId), ':slice' => $slice, ':id' => $userId]);
    }

    /**
     * Earlier versions stored MFA secrets as they are. Not a one-time migration, because an update
     * that was rolled back can leave such values behind again.
     */
    public function encryptMfaSecrets(): void
    {
        $plain = $this->pdo->query("SELECT id, mfa_secret FROM users WHERE mfa_secret <> '' AND mfa_secret NOT LIKE 'enc:%'")->fetchAll();
        if ($plain === []) {
            return;
        }

        // Overwrites the old values in the file instead of only releasing their space.
        $this->pdo->exec('PRAGMA secure_delete = ON');
        foreach ($plain as $row) {
            // The old value is compared, because another process may have been faster.
            $this->pdo->prepare('UPDATE users SET mfa_secret = :sealed WHERE id = :id AND mfa_secret = :plain')->execute([
                ':sealed' => $this->mfaBox->seal((string) $row['mfa_secret'], 'user:' . (int) $row['id']),
                ':id' => (int) $row['id'],
                ':plain' => (string) $row['mfa_secret'],
            ]);
        }
        $this->pdo->query('PRAGMA wal_checkpoint(TRUNCATE)')->fetchAll();
    }

    /**
     * Accepts a code once: somebody who saw it cannot use it again.
     *
     * @param array<string, mixed> $user
     */
    private function acceptMfaCode(array $user, string $code): bool
    {
        $secret = (string) $user['mfa_secret'];
        if (SecretBox::isSealed($secret)) {
            $secret = $this->mfaBox->open($secret, 'user:' . (int) $user['id']);
        }
        if ($secret === null || $secret === '') {
            $this->logger->warning('The MFA secret of an account cannot be read. Was FCC_APP_SECRET changed? Run php bin/user.php mfa <email> off, then on.', ['userId' => (int) $user['id']]);
            return false;
        }

        $slice = $this->totpService->matchingSlice($secret, $code);
        if ($slice === null) {
            return false;
        }

        $stmt = $this->pdo->prepare(
            'UPDATE users SET mfa_last_slice = :slice WHERE id = :id AND (mfa_last_slice IS NULL OR mfa_last_slice < :slice)'
        );
        $stmt->bindValue(':slice', $slice, PDO::PARAM_INT);
        $stmt->bindValue(':id', (int) $user['id'], PDO::PARAM_INT);
        $stmt->execute();

        return $stmt->rowCount() === 1;
    }

    private function wasUsedFrom(int $userId, string $ip): bool
    {
        $stmt = $this->pdo->prepare(
            "SELECT COUNT(*) FROM sessions WHERE user_id = :id AND ip_address = :ip AND created_at > datetime('now', '-30 days')"
        );
        $stmt->execute([':id' => $userId, ':ip' => $ip]);

        return (int) $stmt->fetchAll(PDO::FETCH_COLUMN)[0] > 0;
    }

    private function persistSession(int $userId, string $sessionKey, string $ip, string $userAgent): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO sessions (user_id, session_id, ip_address, user_agent, created_at, last_seen_at)
             VALUES (:user_id, :session_id, :ip_address, :user_agent, datetime(\'now\'), datetime(\'now\'))'
        );
        $stmt->execute([
            ':user_id' => $userId,
            ':session_id' => $sessionKey,
            ':ip_address' => $ip,
            ':user_agent' => mb_substr($userAgent, 0, 512),
        ]);
    }

    private function resolveDummyVerifyHash(): string
    {
        if ($this->dummyVerifyHash !== null) {
            return $this->dummyVerifyHash;
        }

        try {
            $stmt = $this->pdo->query("SELECT password_hash FROM users WHERE password_hash IS NOT NULL AND password_hash <> '' LIMIT 1");
            if ($stmt !== false) {
                $candidate = $stmt->fetchColumn();
                if (is_string($candidate) && $candidate !== '' && $this->isSupportedPasswordHash($candidate)) {
                    $this->dummyVerifyHash = $candidate;
                    return $this->dummyVerifyHash;
                }
            }
        } catch (\Throwable) {
            // Fall back to generating a local dummy hash.
        }

        $seed = 'dummy:' . $this->appSecret;
        $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_DEFAULT;
        $generated = password_hash($seed, $algo);
        if (!is_string($generated) || !$this->isSupportedPasswordHash($generated)) {
            $generated = password_hash($seed, PASSWORD_DEFAULT);
            if (!is_string($generated) || !$this->isSupportedPasswordHash($generated)) {
                throw new \RuntimeException('Unable to initialize dummy password hash.');
            }
        }

        $this->dummyVerifyHash = $generated;

        return $this->dummyVerifyHash;
    }

    private function isSupportedPasswordHash(string $hash): bool
    {
        $info = password_get_info($hash);

        return is_array($info) && ((int) ($info['algo'] ?? 0)) !== 0;
    }
}
