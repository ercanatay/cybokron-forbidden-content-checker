<?php

declare(strict_types=1);

namespace ForbiddenChecker\Tests;

/**
 * Nobody but the owner may read the storage, in new and in existing installations.
 */
final class StoragePermissionsTest extends TestCase
{
    public function run(): void
    {
        // New installation.
        $root = $this->install('new');
        $this->load($root);
        $this->assertSame(
            ['' => 0700, '/logs' => 0700, '/reports' => 0700, '/checker.sqlite' => 0600, '/checker.sqlite-wal' => 0600, '/logs/app.log' => 0600],
            $this->modes($root, ['', '/logs', '/reports', '/checker.sqlite', '/checker.sqlite-wal', '/logs/app.log'])
        );

        // Installation of an earlier version.
        $root = $this->install('old');
        mkdir($root . '/storage/logs', 0755, true);
        chmod($root . '/storage', 0755);
        touch($root . '/storage/checker.sqlite');
        chmod($root . '/storage/checker.sqlite', 0644);
        touch($root . '/storage/logs/app.log');
        chmod($root . '/storage/logs/app.log', 0644);
        $this->load($root);
        $this->assertSame(['' => 0700, '/checker.sqlite' => 0600, '/logs/app.log' => 0600], $this->modes($root, ['', '/checker.sqlite', '/logs/app.log']));

        // Web and worker as different users of one group.
        $root = $this->install('shared');
        mkdir($root . '/storage', 0775);
        chmod($root . '/storage', 0775);
        touch($root . '/storage/checker.sqlite');
        chmod($root . '/storage/checker.sqlite', 0664);
        $this->load($root);
        $this->assertSame(['' => 0770, '/checker.sqlite' => 0660, '/logs' => 0770, '/logs/app.log' => 0660], $this->modes($root, ['', '/checker.sqlite', '/logs', '/logs/app.log']), 'The group keeps its access.');

        // Only storage/ itself is ours; the directory of a database elsewhere may not be.
        $root = $this->install('elsewhere');
        mkdir($root . '/data');
        chmod($root . '/data', 0755);
        $this->load($root, 'data/checker.sqlite');
        $this->assertSame([0755, 0600], [fileperms($root . '/data') & 0777, fileperms($root . '/data/checker.sqlite') & 0777]);
    }

    private function install(string $name): string
    {
        $root = $this->tmpDir() . '/permissions-' . $name;
        mkdir($root);

        return $root;
    }

    /** In its own process with the usual umask, because the umask belongs to the process. */
    private function load(string $root, string $dbPath = 'storage/checker.sqlite'): void
    {
        $code = 'umask(0022); require ' . var_export(dirname(__DIR__) . '/src/bootstrap.php', true) . ';'
            . '$config = ForbiddenChecker\Config::load(' . var_export($root, true) . ');'
            . '$pdo = (new ForbiddenChecker\Infrastructure\Db\Database($config["db_path"]))->pdo(); $pdo->exec("CREATE TABLE IF NOT EXISTS t (x)");'
            . '(new ForbiddenChecker\Infrastructure\Logging\Logger($config["log_file"]))->info("x"); clearstatcache();'
            . 'foreach (["", "/logs", "/reports", "/checker.sqlite", "/checker.sqlite-wal", "/logs/app.log"] as $path) { $modes[$path] = @fileperms(' . var_export($root . '/storage', true) . ' . $path) & 0777; }'
            . 'echo json_encode($modes);';
        // A file, because /dev/stderr cannot be opened everywhere, e.g. not if it is a socket.
        $errors = $this->tmpDir() . '/permissions.err';
        $process = proc_open([PHP_BINARY, '-r', $code], [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', $errors, 'w']], $pipes, null, ['FCC_DB_PATH' => $dbPath] + getenv());
        $this->assertTrue(is_resource($process), 'Could not start PHP.');
        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        $this->assertSame(0, proc_close($process), $output . file_get_contents($errors));
        $this->loaded = (array) json_decode($output, true);
        $this->assertSame(6, count($this->loaded), $output . file_get_contents($errors));
        clearstatcache();
    }

    /** @var array<string, int> Modes while the database was open */
    private array $loaded = [];

    /**
     * @param array<int, string> $paths
     * @return array<string, int>
     */
    private function modes(string $root, array $paths): array
    {
        return array_replace(array_fill_keys($paths, 0), array_intersect_key($this->loaded, array_flip($paths)));
    }
}
