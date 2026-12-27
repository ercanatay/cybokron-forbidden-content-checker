<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Security;

use PDO;

final class RateLimiter
{
    public function __construct(private readonly PDO $pdo, private readonly int $windowSec)
    {
    }

    public function check(string $bucket, int $maxHits): bool
    {
        $now = time();

        $cleanup = $this->pdo->prepare('DELETE FROM rate_limits WHERE reset_at <= :now');
        $cleanup->execute([':now' => $now]);

        // Count in a single statement so parallel requests cannot race on the same bucket.
        $hit = $this->pdo->prepare(
            'INSERT INTO rate_limits (bucket, hits, reset_at) VALUES (:bucket, 1, :reset_at)
             ON CONFLICT(bucket) DO UPDATE SET hits = hits + 1'
        );
        $hit->execute([
            ':bucket' => $bucket,
            ':reset_at' => $now + $this->windowSec,
        ]);

        $stmt = $this->pdo->prepare('SELECT hits FROM rate_limits WHERE bucket = :bucket');
        $stmt->execute([':bucket' => $bucket]);
        $hits = (int) $stmt->fetchColumn();
        $stmt->closeCursor();

        return $hits <= $maxHits;
    }
}
