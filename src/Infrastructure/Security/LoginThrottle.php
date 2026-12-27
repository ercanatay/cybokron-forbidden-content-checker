<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

use PDO;

/**
 * Slows down password and MFA guessing per account.
 *
 * An attempt is counted before the password is checked and forgotten when the login succeeds, so
 * parallel attempts cannot slip through. Unknown accounts are treated alike.
 */
final class LoginThrottle
{
    /** Attempts of one network on one account; the waiting time doubles from there. */
    private const FREE_PER_NETWORK = 5;
    private const FIRST_WAIT = 30;
    private const LONGEST_WAIT = 900;

    /** Attempts of all networks on one account. The wait is short: it hits the owner as well. */
    private const FREE_PER_ACCOUNT = 20;
    private const ACCOUNT_WAIT = 60;

    private const FORGET_AFTER = 3600;

    public function __construct(private readonly PDO $pdo)
    {
    }

    /**
     * @param bool $isKnownNetwork The account was used from there before; attackers elsewhere must
     *                             not be able to lock its owner out
     * @return int Seconds to wait; 0 when the attempt may go on
     */
    public function begin(string $email, string $network, bool $isKnownNetwork): int
    {
        $now = time();
        [$pairKey, $accountKey] = $this->keys($email, $network);

        // One writer at a time, or parallel attempts would all see the old count.
        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $this->pdo->prepare('DELETE FROM login_attempts WHERE last_attempt_at <= :limit')->execute([':limit' => $now - self::FORGET_AFTER]);

            $rows = [];
            foreach ($isKnownNetwork ? [$pairKey] : [$pairKey, $accountKey] as $key) {
                $stmt = $this->pdo->prepare('SELECT attempts, locked_until FROM login_attempts WHERE key = :key');
                $stmt->execute([':key' => $key]);
                $rows[$key] = $stmt->fetchAll()[0] ?? ['attempts' => 0, 'locked_until' => 0];
            }

            $wait = max(array_map(static fn (array $row): int => (int) $row['locked_until'] - $now, $rows));
            if ($wait <= 0) {
                foreach ($rows as $key => $row) {
                    $attempts = (int) $row['attempts'] + 1;
                    $this->pdo->prepare(
                        'INSERT INTO login_attempts (key, attempts, last_attempt_at, locked_until) VALUES (:key, :attempts, :now, :until)
                         ON CONFLICT(key) DO UPDATE SET attempts = excluded.attempts, last_attempt_at = excluded.last_attempt_at, locked_until = excluded.locked_until'
                    )->execute([
                        ':key' => $key,
                        ':attempts' => $attempts,
                        ':now' => $now,
                        ':until' => $now + ($key === $pairKey ? $this->networkWait($attempts) : $this->accountWait($attempts)),
                    ]);
                }
            }
            $this->pdo->exec('COMMIT');

            return max(0, $wait);
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
    }

    public function succeeded(string $email, string $network): void
    {
        $this->pdo->prepare('DELETE FROM login_attempts WHERE key IN (?, ?)')->execute($this->keys($email, $network));
    }

    private function networkWait(int $attempts): int
    {
        return $attempts < self::FREE_PER_NETWORK
            ? 0
            : min(self::LONGEST_WAIT, self::FIRST_WAIT * 2 ** min(10, $attempts - self::FREE_PER_NETWORK));
    }

    private function accountWait(int $attempts): int
    {
        return $attempts < self::FREE_PER_ACCOUNT ? 0 : self::ACCOUNT_WAIT;
    }

    /** @return array{0: string, 1: string} */
    private function keys(string $email, string $network): array
    {
        return ['network:' . hash('sha256', $email . "\n" . $network), 'account:' . hash('sha256', $email)];
    }
}
