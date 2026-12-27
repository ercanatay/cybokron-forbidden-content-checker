<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Audit;

use PDO;

/**
 * Audit trail with bounds: visitors who are not logged in can cause entries.
 */
final class AuditLog
{
    private const MAX_DETAIL_LENGTH = 500;
    private const MAX_FAILED_LOGINS = 10000;

    public function __construct(private readonly PDO $pdo, private readonly int $retentionDays = 365)
    {
    }

    /**
     * @param array<string, mixed> $details
     */
    public function record(?int $userId, string $event, array $details): void
    {
        array_walk_recursive($details, static function (mixed &$value): void {
            $value = is_string($value) ? mb_substr($value, 0, self::MAX_DETAIL_LENGTH, 'UTF-8') : $value;
        });

        $this->pdo->prepare(
            "INSERT INTO audit_logs (user_id, event, details_json, created_at)
             VALUES (:user_id, :event, :details_json, datetime('now'))"
        )->execute([
            ':user_id' => $userId,
            ':event' => $event,
            ':details_json' => (string) json_encode($details, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
        ]);

        if (random_int(1, 100) === 1) {
            $this->prune();
        }
    }

    public function prune(): void
    {
        $age = [':age' => '-' . $this->retentionDays . ' days'];
        $this->pdo->prepare("DELETE FROM audit_logs WHERE created_at < datetime('now', :age)")->execute($age);
        $this->pdo->prepare("DELETE FROM sessions WHERE last_seen_at < datetime('now', :age)")->execute($age);
        $this->pdo->exec(
            "DELETE FROM audit_logs
             WHERE event = 'auth.login.failed'
               AND id <= (SELECT id FROM audit_logs WHERE event = 'auth.login.failed' ORDER BY id DESC LIMIT 1 OFFSET " . self::MAX_FAILED_LOGINS . ')'
        );
    }
}
