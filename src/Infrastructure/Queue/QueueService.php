<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Queue;

use PDO;

final class QueueService
{
    public function __construct(private readonly PDO $pdo, private readonly int $staleAfterSec)
    {
    }

    public function enqueue(int $scanJobId): void
    {
        $stmt = $this->pdo->prepare(
            "UPDATE scan_jobs
             SET status = 'queued', queued_at = datetime('now')
             WHERE id = :id"
        );
        $stmt->execute([':id' => $scanJobId]);
    }

    public function recoverStaleJobs(): int
    {
        $stmt = $this->pdo->prepare(
            "UPDATE scan_jobs
             SET status = 'queued', worker_id = NULL
             WHERE status = 'running'
               AND updated_at < datetime('now', :threshold)"
        );
        $stmt->execute([
            ':threshold' => '-' . $this->staleAfterSec . ' seconds',
        ]);

        return $stmt->rowCount();
    }

    /**
     * @return array<string, mixed>|null
     */
    public function claimNext(string $workerId): ?array
    {
        // Take the write lock up front: upgrading a read transaction fails immediately with
        // "database is locked" when another process has written in between.
        $this->pdo->exec('BEGIN IMMEDIATE');

        try {
            $jobId = $this->pdo->query(
                "SELECT id
                 FROM scan_jobs
                 WHERE status = 'queued'
                 ORDER BY created_at ASC, id ASC
                 LIMIT 1"
            )->fetchAll(PDO::FETCH_COLUMN)[0] ?? null;

            $job = null;
            if ($jobId !== null) {
                $update = $this->pdo->prepare(
                    "UPDATE scan_jobs
                     SET status = 'running', worker_id = :worker_id, started_at = datetime('now'), updated_at = datetime('now')
                     WHERE id = :id"
                );
                $update->execute([
                    ':id' => (int) $jobId,
                    ':worker_id' => $workerId,
                ]);

                $jobStmt = $this->pdo->prepare('SELECT * FROM scan_jobs WHERE id = :id');
                $jobStmt->execute([':id' => (int) $jobId]);
                $job = $jobStmt->fetchAll()[0] ?? null;
            }

            $this->pdo->exec('COMMIT');

            return $job;
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
    }

    /**
     * Cancels a job that has not finished yet. Returns false when there is none.
     */
    public function markCancelled(int $jobId): bool
    {
        $stmt = $this->pdo->prepare(
            "UPDATE scan_jobs
             SET status = 'cancelled', finished_at = datetime('now'), updated_at = datetime('now')
             WHERE id = :id AND status IN ('pending', 'queued', 'running')"
        );
        $stmt->execute([':id' => $jobId]);

        return $stmt->rowCount() === 1;
    }
}
