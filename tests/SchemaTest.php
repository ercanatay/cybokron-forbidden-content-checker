<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

use ForbiddenChecker\Infrastructure\Db\Database;
use ForbiddenChecker\Infrastructure\Db\Migrator;

final class SchemaTest extends TestCase
{
    public function run(): void
    {
        $dbPath = $this->tmpDir() . '/test-checker.sqlite';
        @unlink($dbPath);

        $db = new Database($dbPath);
        $migrator = new Migrator($db->pdo(), dirname(__DIR__) . '/database/schema.sql');
        $migrator->migrate();

        $tables = [
            'users', 'roles', 'user_roles', 'sessions', 'api_tokens',
            'scan_profiles', 'scan_jobs', 'scan_targets', 'scan_results', 'scan_matches',
            'keyword_sets', 'keyword_terms', 'suppression_rules',
            'notifications', 'webhooks', 'email_subscriptions',
            'audit_logs', 'system_settings', 'migration_versions', 'rate_limits',
            'tags', 'scan_job_tags', 'scheduled_scans'
        ];

        foreach ($tables as $table) {
            $stmt = $db->pdo()->prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = :name");
            $stmt->execute([':name' => $table]);
            $this->assertSame($table, $stmt->fetchColumn(), 'Missing table: ' . $table);
        }

        // Databases of earlier versions get the new columns; running again changes nothing.
        $pdo = $db->pdo();
        $pdo->exec("INSERT INTO scan_jobs (created_by, status, keywords_json, exclude_keywords_json, options_json, created_at, updated_at)
            VALUES (1, 'queued', '[]', '[]', '{}', datetime('now'), datetime('now'))");
        $pdo->exec('ALTER TABLE scan_jobs DROP COLUMN attempts');
        $migrator->migrate();
        $migrator->migrate();
        $this->assertSame(0, (int) $pdo->query('SELECT attempts FROM scan_jobs')->fetchColumn());

        $admin = $db->pdo()->query("SELECT email FROM users WHERE email = 'admin@example.com' LIMIT 1")->fetchColumn();
        $this->assertSame('admin@example.com', $admin, 'Default admin user should be seeded.');
    }
}
