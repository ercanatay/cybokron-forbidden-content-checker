<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Queue;

use PDO;

final class QueueService
{
    /** A job that stops the worker this often is given up, or it would stop it forever. */
    public const MAX_ATTEMPTS = 3;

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

    public function countWaiting(int $userId): int
    {
        $stmt = $this->pdo->prepare("SELECT COUNT(*) FROM scan_jobs WHERE created_by = :id AND status = 'queued'");
        $stmt->execute([':id' => $userId]);

        return (int) $stmt->fetchAll(PDO::FETCH_COLUMN)[0];
    }

    /**
     * Puts interrupted jobs back into the queue, or fails them after MAX_ATTEMPTS.
     *
     * @return int Number of jobs that were queued again
     */
    public function recoverStaleJobs(): int
    {
        $stale = "status = 'running' AND updated_at < datetime('now', :threshold)";
        $threshold = [':threshold' => '-' . $this->staleAfterSec . ' seconds'];

        $this->pdo->exec('BEGIN IMMEDIATE');
        try {
            $exhausted = $this->pdo->prepare("SELECT id FROM scan_jobs WHERE $stale AND attempts >= " . self::MAX_ATTEMPTS);
            $exhausted->execute($threshold);
            foreach ($exhausted->fetchAll(PDO::FETCH_COLUMN) as $jobId) {
                $this->failInterruptedJob((int) $jobId);
            }

            $stmt = $this->pdo->prepare("UPDATE scan_jobs SET status = 'queued', worker_id = NULL WHERE $stale");
            $stmt->execute($threshold);
            $recovered = $stmt->rowCount();

            $this->pdo->exec('COMMIT');

            return $recovered;
        } catch (\Throwable $e) {
            $this->pdo->exec('ROLLBACK');
            throw $e;
        }
    }

    private function failInterruptedJob(int $jobId): void
    {
        // Targets are processed in order, so the first one without a result is the one that failed.
        $this->pdo->prepare(
            "INSERT INTO scan_results (scan_job_id, target, status, error_code, error_message, fetch_details_json, created_at)
             SELECT scan_job_id, raw_target, 'failed', 'worker_interrupted', :message, '[]', datetime('now')
             FROM scan_targets
             WHERE scan_job_id = :id
             ORDER BY id
             LIMIT 1 OFFSET (SELECT COUNT(*) FROM scan_results WHERE scan_job_id = :id)"
        )->execute([
            ':id' => $jobId,
            ':message' => 'The scan was interrupted ' . self::MAX_ATTEMPTS . ' times at this target and given up. Later targets were not checked.',
        ]);

        $count = static fn (string $status): string => "(SELECT COUNT(*) FROM scan_results WHERE scan_job_id = scan_jobs.id AND status = '$status')";
        $matches = static fn (int $suppressed): string => "(SELECT COUNT(*) FROM scan_matches sm JOIN scan_results sr ON sr.id = sm.scan_result_id
                 WHERE sr.scan_job_id = scan_jobs.id AND sm.is_suppressed = $suppressed)";
        $this->pdo->prepare(
            "UPDATE scan_jobs
             SET status = 'failed', worker_id = NULL, finished_at = datetime('now'), updated_at = datetime('now'),
                 completed_count = {$count('completed')},
                 partial_count = {$count('partial')},
                 cancelled_count = {$count('cancelled')},
                 failed_count = target_count - {$count('completed')} - {$count('partial')} - {$count('cancelled')},
                 match_count = {$matches(0)},
                 suppressed_count = {$matches(1)}
             WHERE id = :id"
        )->execute([':id' => $jobId]);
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
                     SET status = 'running', attempts = attempts + 1, worker_id = :worker_id, started_at = datetime('now'), updated_at = datetime('now')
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
