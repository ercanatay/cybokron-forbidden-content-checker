<?php

declare(strict_types=1);

namespace ForbiddenChecker\Infrastructure\Update;

use Closure;
use FilesystemIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/**
 * Exchanges the code of an installation by renaming its top-level entries. Nothing is deleted or
 * overwritten, so every step can be taken back, also after a failure in the middle.
 */
final class CodeSwap
{
    /** @var array<int, array{0: string, 1: string}> Finished renames, oldest first */
    private array $moves = [];

    /**
     * @param Closure(string): bool $isPreserved Whether a top-level entry (data, configuration) stays where it is
     */
    public function __construct(private readonly string $root, private readonly Closure $isPreserved)
    {
    }

    /**
     * @param string $newRoot Complete new code, on the same file system as the installation
     * @param string $oldRoot Empty directory that receives the present code
     */
    public function replace(string $newRoot, string $oldRoot): void
    {
        foreach ($this->entries($this->root) as $name) {
            $this->move($this->root . '/' . $name, $oldRoot . '/' . $name);
        }
        foreach ($this->entries($newRoot) as $name) {
            $this->move($newRoot . '/' . $name, $this->root . '/' . $name);
        }
    }

    public function undo(): void
    {
        while ($this->moves !== []) {
            [$from, $to] = $this->moves[count($this->moves) - 1];
            $this->rename($to, $from);
            array_pop($this->moves);
        }
    }

    /**
     * @return array<string, string> Relative path => SHA-256 of all code files
     */
    public function manifest(): array
    {
        $manifest = [];
        foreach ($this->entries($this->root) as $name) {
            $path = $this->root . '/' . $name;
            $files = is_dir($path) && !is_link($path) ? self::tree($path) : [new SplFileInfo($path)];
            foreach ($files as $file) {
                $relative = substr($file->getPathname(), strlen($this->root) + 1);
                if ($file->isLink()) {
                    $manifest[$relative] = 'link:' . $file->getLinkTarget();
                } elseif ($file->isFile()) {
                    $manifest[$relative] = (string) hash_file('sha256', $file->getPathname());
                }
            }
        }
        ksort($manifest);

        return $manifest;
    }

    public static function removeTree(string $path): void
    {
        if (is_dir($path) && !is_link($path)) {
            foreach (self::tree($path) as $item) {
                $item->isDir() && !$item->isLink() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
            }
            @rmdir($path);
        } elseif (is_link($path) || is_file($path)) {
            @unlink($path);
        }
    }

    /** @return iterable<SplFileInfo> Children before their directories */
    private static function tree(string $path): iterable
    {
        return new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
    }

    /** @return array<int, string> */
    private function entries(string $directory): array
    {
        $names = array_map('strval', array_diff(scandir($directory) ?: [], ['.', '..']));

        return array_values(array_filter($names, fn (string $name): bool => !($this->isPreserved)($name)));
    }

    private function move(string $from, string $to): void
    {
        $this->rename($from, $to);
        $this->moves[] = [$from, $to];
    }

    private function rename(string $from, string $to): void
    {
        if (file_exists($to) || is_link($to) || !@rename($from, $to)) {
            throw new \RuntimeException('Unable to move ' . $from . ' to ' . $to . '.');
        }
    }
}
