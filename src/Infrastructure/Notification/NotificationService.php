<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Notification;

use ForbiddenChecker\Infrastructure\Logging\Logger;
use ForbiddenChecker\Infrastructure\Security\SafeHttpClient;
use PDO;

final class NotificationService
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly Logger $logger,
        private readonly SafeHttpClient $webhookClient,
        private readonly string $defaultWebhookUrl,
        private readonly string $webhookSecret,
        private readonly int $maxRetries,
        private readonly bool $emailEnabled,
        private readonly string $emailFrom
    ) {
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function notifyScanCompleted(int $scanJobId, array $payload): void
    {
        $this->sendWebhook($scanJobId, $payload);
        $this->sendEmailDigest($scanJobId, $payload);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function sendWebhook(int $scanJobId, array $payload): void
    {
        $secrets = [];
        if ($this->defaultWebhookUrl !== '') {
            $secrets[$this->defaultWebhookUrl] = $this->webhookSecret;
        }
        foreach ($this->pdo->query('SELECT url, secret FROM webhooks WHERE is_active = 1')->fetchAll() as $row) {
            $url = trim((string) $row['url']);
            if ($url !== '') {
                $secrets[$url] = (string) $row['secret'] !== '' ? (string) $row['secret'] : $this->webhookSecret;
            }
        }

        $body = (string) json_encode([
            'event' => 'scan.completed',
            'scanJobId' => $scanJobId,
            'payload' => $payload,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        foreach ($secrets as $url => $secret) {
            $this->deliver($scanJobId, (string) $url, $secret, $body);
        }
    }

    private function deliver(int $scanJobId, string $url, string $secret, string $body): void
    {
        // The same for every attempt, so that a receiver can recognize a repeated event.
        $eventId = 'msg_' . bin2hex(random_bytes(16));

        for ($attempt = 1; ; $attempt++) {
            $response = $this->webhookClient->post($url, $body, [
                'Content-Type: application/json',
                ...WebhookSigner::headers($secret, $eventId, time(), $body),
            ]);
            if ($response['success'] || !$response['retry'] || $attempt > $this->maxRetries) {
                break;
            }
            usleep(250000 * 2 ** $attempt);
        }

        if (!$response['success']) {
            // Without the URL: the address of many services contains a password.
            $this->logger->warning('A webhook could not be delivered.', ['scanJobId' => $scanJobId, 'eventId' => $eventId, 'error' => $response['error']]);
        }

        $this->pdo->prepare(
            'INSERT INTO notifications (scan_job_id, channel, destination, status, response_payload, created_at)
             VALUES (:scan_job_id, :channel, :destination, :status, :response_payload, datetime(\'now\'))'
        )->execute([
            ':scan_job_id' => $scanJobId,
            ':channel' => 'webhook',
            ':destination' => $url,
            ':status' => $response['success'] ? 'sent' : 'failed',
            ':response_payload' => json_encode([
                'eventId' => $eventId,
                'attempts' => $attempt,
                'httpCode' => $response['status_code'],
                'error' => $response['error'],
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
        ]);
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function sendEmailDigest(int $scanJobId, array $payload): void
    {
        if (!$this->emailEnabled) {
            return;
        }

        $stmt = $this->pdo->query("SELECT email FROM email_subscriptions WHERE is_active = 1");
        $subscribers = $stmt->fetchAll();
        if (!$subscribers) {
            return;
        }

        $subject = 'Cybokron Forbidden Content Checker - Scan Completed #' . $scanJobId;
        $body = "Scan #{$scanJobId} completed.\n\n" . json_encode($payload, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        foreach ($subscribers as $row) {
            $email = trim((string) ($row['email'] ?? ''));
            if ($email === '') {
                continue;
            }

            $headers = [
                'From: ' . $this->emailFrom,
                'Content-Type: text/plain; charset=UTF-8',
            ];

            $sent = @mail($email, $subject, $body, implode("\r\n", $headers));
            $ins = $this->pdo->prepare(
                'INSERT INTO notifications (scan_job_id, channel, destination, status, response_payload, created_at)
                 VALUES (:scan_job_id, :channel, :destination, :status, :response_payload, datetime(\'now\'))'
            );
            $ins->execute([
                ':scan_job_id' => $scanJobId,
                ':channel' => 'email',
                ':destination' => $email,
                ':status' => $sent ? 'sent' : 'failed',
                ':response_payload' => null,
            ]);
        }
    }
}
