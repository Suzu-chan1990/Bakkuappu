<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use Bakkuappu\Support\Process;

/**
 * Free space check before a backup, so the disk does not run full in the middle of a dump.
 */
final class DiskSpace
{
    // Safety margin on top of the estimate
    private const int MARGIN = 100 * 1024 * 1024;

    public static function free(string $path): ?int
    {
        $free = function_exists('disk_free_space') ? @disk_free_space($path) : false;
        if ($free !== false) return (int) $free;
        // disk_free_space is often disabled (disable_functions): ask df instead
        if (Process::which('df') === null) return null;
        $r = Process::capture('df -Pk ' . escapeshellarg($path) . ' 2>/dev/null');
        if ($r === null || $r[0] !== 0) return null;
        $line = preg_split('/\s+/', trim((string) end($r[1])));
        return isset($line[3]) && ctype_digit($line[3]) ? (int) $line[3] * 1024 : null;
    }

    /**
     * Estimated size of the next backup of $kind: the last backup of that kind plus 20 %,
     * otherwise the database size or the size of wp-content.
     */
    public static function estimate(string $vaultPath, string $kind): ?int
    {
        $increments = [];
        foreach (BackupFile::all($vaultPath) as $b) {
            $seq = (int) ($b['header']['chain']['seq'] ?? 0);
            if ($kind === 'files-inc') {
                if ($b['kind'] === 'files' && $seq > 0) $increments[] = $b['size'];
                continue;
            }
            // A full files backup is estimated from a full one, not from a small increment
            if ($b['kind'] === $kind && $seq === 0) return (int) ($b['size'] * 1.2);
        }
        if ($kind === 'files-inc') {
            // Only used when the chain really continues (see BackupService): twice the largest
            // of the last increments; unknown before the first increment of the vault
            return $increments !== [] ? (int) (max(array_slice($increments, 0, 5)) * 2) : null;
        }
        if ($kind === 'db') {
            global $wpdb;
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time size query on information_schema, nothing to cache
            $size = $wpdb->get_var($wpdb->prepare(
                'SELECT SUM(data_length + index_length) FROM information_schema.TABLES WHERE table_schema = %s',
                DB_NAME
            ));
            return $size !== null ? (int) $size : null;
        }
        // Folders of the files backup (wp-content and plugins/uploads outside it); du is fast
        // compared with the backup itself
        if (Process::which('du') === null) return null;
        $total = 0;
        foreach (FileLayout::paths(FileLayout::current()) as $dir) {
            $r = Process::capture('du -sk ' . escapeshellarg($dir) . ' 2>/dev/null');
            if ($r === null || $r[0] !== 0 || !preg_match('/^(\d+)/', (string) ($r[1][0] ?? ''), $m)) return null;
            $total += (int) $m[1] * 1024;
        }
        return $total;
    }

    /**
     * @return array{ok:bool,free:?int,needed:?int}
     */
    public static function check(string $vaultPath, string $kind): array
    {
        $free = self::free($vaultPath);
        $estimate = self::estimate($vaultPath, $kind);
        if ($free === null || $estimate === null) {
            return ['ok' => true, 'free' => $free, 'needed' => null];
        }
        $needed = $estimate + self::MARGIN;
        return ['ok' => $free >= $needed, 'free' => $free, 'needed' => $needed];
    }
}
