<?php
declare(strict_types=1);

namespace Bakkuappu\Remote;

use Bakkuappu\Crypt\BackupCrypto;
use Bakkuappu\Storage\BackupFile;
use RuntimeException;

/**
 * Copies backups to the offsite targets and brings them back.
 *
 * - remote-<site>.json in the vault records which backup is on which target, so missing
 *   uploads are caught up by the next job (oldest first, chains in order).
 * - Next to every backup, a small "<name>.json" sidecar is uploaded with the non-secret header
 *   data (kind, time, site, chain). A restore from the target uses it to find the members of a
 *   chain without downloading the large files.
 * - Safety backups made before a restore are not uploaded.
 */
final class RemoteSync
{
    public function __construct(private readonly string $vaultPath)
    {
    }

    private function statePath(): string
    {
        return $this->vaultPath . DIRECTORY_SEPARATOR . 'remote-' . substr(hash('sha256', BackupCrypto::siteId()), 0, 12) . '.json';
    }

    /** @return array<string,array<string,int>> target id => [backup name => upload time] */
    public function state(): array
    {
        $s = json_decode((string) @file_get_contents($this->statePath()), true);
        return is_array($s) ? $s : [];
    }

    /** @param array<string,array<string,int>> $state */
    private function save(array $state): void
    {
        $tmp = $this->statePath() . '.part';
        if (@file_put_contents($tmp, (string) wp_json_encode($state), LOCK_EX) !== false) {
            @chmod($tmp, 0600);
            @rename($tmp, $this->statePath());
        }
    }

    /**
     * Uploads every local backup that is not on a target yet (oldest first).
     *
     * @param list<Target> $targets
     * @param callable(string):void $log
     * @return list<string> errors (empty = everything is offsite)
     */
    public function uploadPending(array $targets, callable $log): array
    {
        $backups = array_reverse(BackupFile::all($this->vaultPath)); // oldest first
        $state = $this->state();
        $errors = [];
        foreach ($targets as $target) {
            $done = $state[$target->id()] ?? [];
            $remote = null;
            foreach ($backups as $b) {
                if (isset($done[$b['name']]) || in_array($b['label'], ['prerestore', 'upload'], true)) continue;
                // Already there with the same size (e.g. the local state was lost): no second upload
                try {
                    $remote ??= $target->listFiles();
                } catch (\Throwable $e) {
                    $errors[] = $target->label() . ': ' . $e->getMessage();
                    break;
                }
                if (($remote[$b['name']] ?? -1) === $b['size'] && isset($remote[$b['name'] . '.json'])) {
                    $state[$target->id()][$b['name']] = time();
                    $this->save($state);
                    continue;
                }
                $log('Offsite copy to ' . $target->label() . ': ' . $b['name'] . ' (' . size_format($b['size']) . ') ...');
                try {
                    $target->upload($b['path'], $b['name'], $log);
                    $target->putText($b['name'] . '.json', self::sidecar($b));
                    $state[$target->id()][$b['name']] = time();
                    $this->save($state);
                } catch (\Throwable $e) {
                    // One failed transfer usually means the target is unreachable: stop here,
                    // the next job continues with this backup
                    $errors[] = $target->label() . ': ' . $e->getMessage();
                    break;
                }
            }
        }
        // Forget entries of backups that no longer exist locally (they stay on the target)
        $names = array_column($backups, 'name');
        foreach ($state as $id => $list) {
            $state[$id] = array_intersect_key($list, array_flip($names));
        }
        $this->save($state);
        return $errors;
    }

    /**
     * Header summary for the sidecar (no secrets: the header is not encrypted either).
     *
     * @param array{name:string,kind:string,time:int,size:int,label:string,header:array<string,mixed>} $b
     */
    private static function sidecar(array $b): string
    {
        $h = $b['header'];
        return (string) wp_json_encode([
            'name'    => $b['name'],
            'kind'    => $b['kind'],
            'created' => $b['time'],
            'size'    => $b['size'],
            'label'   => $b['label'],
            'site'    => (string) ($h['site'] ?? ''),
            'mode'    => (string) ($h['mode'] ?? ''),
            'key_id'  => (string) ($h['key_id'] ?? ''),
            'chain'   => $h['chain'] ?? null,
            'layout'  => $h['layout'] ?? null,
            'plugin'  => (string) ($h['plugin'] ?? ''),
        ]);
    }

    /**
     * Backups on a target, newest first, with the data of their sidecars.
     *
     * @return list<array{name:string,size:int,meta:array<string,mixed>}>
     */
    public static function remoteBackups(Target $target, bool $withMeta = true): array
    {
        $files = $target->listFiles();
        $out = [];
        foreach ($files as $name => $size) {
            if (BackupFile::parse($name) === null) continue;
            $meta = [];
            if ($withMeta && isset($files[$name . '.json'])) {
                try {
                    $meta = json_decode($target->getText($name . '.json'), true) ?: [];
                } catch (\Throwable $e) {
                    $meta = [];
                }
            }
            $out[] = ['name' => $name, 'size' => $size, 'meta' => $meta];
        }
        usort($out, static fn (array $a, array $b): int => strcmp($b['name'], $a['name']));
        return $out;
    }

    /**
     * Brings a backup back into the vault; for an increment also every backup of its chain up
     * to it (only those that are not in the vault yet). Afterwards the normal restore works.
     *
     * @param callable(string):void $log
     * @return list<string> names now in the vault, in restore order
     */
    public function fetch(Target $target, string $name, callable $log): array
    {
        if (BackupFile::parse($name) === null) throw new RuntimeException('Not a Bakkuappu backup name: ' . $name);
        $files = $target->listFiles();
        if (!isset($files[$name])) throw new RuntimeException($name . ' is not on ' . $target->label() . '.');

        $needed = [$name];
        $meta = isset($files[$name . '.json']) ? (json_decode($target->getText($name . '.json'), true) ?: []) : [];
        $chain = $meta['chain'] ?? null;
        if (is_array($chain) && (int) ($chain['seq'] ?? 0) > 0) {
            $bySeq = [(int) $chain['seq'] => $name];
            foreach ($files as $other => $size) {
                if ($other === $name || !str_starts_with($other, 'files_') || BackupFile::parse($other) === null || !isset($files[$other . '.json'])) continue;
                $m = json_decode($target->getText($other . '.json'), true) ?: [];
                $c = $m['chain'] ?? null;
                if (is_array($c) && (string) ($c['id'] ?? '') === (string) $chain['id'] && (int) ($c['seq'] ?? -1) < (int) $chain['seq']) {
                    $bySeq[(int) $c['seq']] = $other;
                }
            }
            ksort($bySeq);
            if (array_keys($bySeq) !== range(0, (int) $chain['seq'])) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
                throw new RuntimeException('The chain of ' . $name . ' is incomplete on ' . $target->label() . '.');
            }
            $needed = array_values($bySeq);
            $earlier = (int) $chain['seq'] - 1;
            $log('Increment #' . (int) $chain['seq'] . ': the full backup' . ($earlier > 0 ? ' and ' . $earlier . ' earlier ' . ($earlier === 1 ? 'increment' : 'increments') : '') . (($earlier > 0) ? ' are' : ' is') . ' needed as well.');
        }

        foreach ($needed as $n) {
            $dest = $this->vaultPath . DIRECTORY_SEPARATOR . $n;
            if (is_file($dest) && filesize($dest) === $files[$n]) {
                $log('Already in the vault: ' . $n);
                continue;
            }
            $log('Downloading ' . $n . ' (' . size_format($files[$n]) . ') from ' . $target->label() . ' ...');
            $target->download($n, $dest);
            @chmod($dest, 0600);
        }
        // Fetched backups are on this target already: no second upload
        $state = $this->state();
        foreach ($needed as $n) {
            $state[$target->id()][$n] = time();
        }
        $this->save($state);
        return $needed;
    }
}
