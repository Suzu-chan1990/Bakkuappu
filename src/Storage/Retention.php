<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use Bakkuappu\Support\Settings;

/**
 * Deletes old backups according to the retention settings.
 *
 * Groups: database backups, file backups (manual + scheduled), and the automatic
 * "before restore" backups (per kind). Uploaded backups are never deleted automatically.
 *
 * Files backups are counted per chain (a full backup with its increments, see Chain): a
 * chain is only deleted as a whole, and the current chain is never deleted, because every
 * increment needs all backups before it.
 * Only called after a successful backup, so the newest good backup always stays.
 */
final class Retention
{
    /**
     * @param list<string> $protect file names that must never be deleted (e.g. just created)
     * @return list<string> deleted file names
     */
    public static function apply(string $vaultPath, array $protect = []): array
    {
        $s = Settings::get();
        $groups = [];
        foreach (BackupFile::all($vaultPath) as $b) {
            if ($b['label'] === 'upload') continue;
            if ($b['label'] === 'prerestore') {
                $groups['prerestore-' . $b['kind']][] = $b;
            } else {
                $groups[$b['kind']][] = $b;
            }
        }

        $limits = [
            'db'               => $s['keep_db'],
            'files'            => $s['keep_files'],
            'prerestore-db'    => $s['keep_prerestore'],
            'prerestore-files' => $s['keep_prerestore'],
        ];

        $deleted = [];

        // Files: keep the newest N chains; older backups without chain count as one each
        if (isset($groups['files'])) {
            $current = (new Chain($vaultPath))->currentId();
            $chains = [];
            foreach ($groups['files'] as $b) {
                $id = (string) ($b['header']['chain']['id'] ?? '');
                $chains[$id !== '' ? 'c:' . $id : 'f:' . $b['name']][] = $b; // newest first
            }
            // The current chain always counts as the newest one (backups made in the same
            // second must not push it behind an older chain)
            if ($current !== '' && isset($chains['c:' . $current])) {
                $chains = ['c:' . $current => $chains['c:' . $current]] + $chains;
            }
            $keep = $limits['files'];
            if ($keep > 0 && count($chains) > $keep) {
                $i = 0;
                foreach ($chains as $key => $members) {
                    if ($i++ < $keep || $key === 'c:' . $current) continue;
                    if (array_intersect(array_column($members, 'name'), $protect) !== []) continue;
                    foreach ($members as $old) {
                        wp_delete_file($old['path']);
                        if (!file_exists($old['path'])) $deleted[] = $old['name'];
                    }
                }
            }
            unset($groups['files']);
        }

        foreach ($groups as $group => $items) {
            $keep = $limits[$group] ?? 0;
            if ($keep < 1 || count($items) <= $keep) continue;
            // BackupFile::all() is sorted newest first
            foreach (array_slice($items, $keep) as $old) {
                if (in_array($old['name'], $protect, true)) continue;
                wp_delete_file($old['path']);
                if (!file_exists($old['path'])) $deleted[] = $old['name'];
            }
        }
        return $deleted;
    }
}
