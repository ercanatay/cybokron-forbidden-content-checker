<?php

declare(strict_types=1);

namespace ForbiddenChecker\Support;

/**
 * The storage holds password hashes, MFA secrets and findings, so only its owner may read it.
 *
 * A database that its group may write is a deliberate setup with different users for web and
 * worker. The group then keeps its access.
 */
final class StoragePermissions
{
    /** Permissions of new files; call before anything is created. */
    public static function restrictNewFiles(string $dbPath): void
    {
        umask(self::isShared($dbPath) ? 0007 : 0077);
    }

    /**
     * Files and directories of earlier versions. Directories are limited to storage/, because other
     * paths may belong to more than this application.
     */
    public static function tighten(string $storageDir, string $dbPath, string $logFile): void
    {
        $denied = self::isShared($dbPath) ? 0007 : 0077;
        foreach ([$storageDir, $storageDir . '/logs', $storageDir . '/reports', $storageDir . '/backups', dirname($dbPath) . '/keys', dirname($dbPath) . '/keys/report-signing.pem', $dbPath, $dbPath . '-wal', $dbPath . '-shm', $logFile] as $path) {
            $mode = @fileperms($path);
            if ($mode !== false && ($mode & $denied) !== 0) {
                // Fails for files of another user, which is no reason to stop.
                @chmod($path, $mode & 07777 & ~$denied);
            }
        }
    }

    private static function isShared(string $dbPath): bool
    {
        clearstatcache(true, $dbPath);

        return ((int) @fileperms($dbPath) & 0020) !== 0;
    }
}
