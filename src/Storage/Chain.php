<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use Bakkuappu\Crypt\BackupCrypto;

/**
 * Incremental files backups: a chain is one full files backup (seq 0) followed by backups that
 * only hold what changed since the previous one (seq 1, 2, ...). GNU tar keeps track of the
 * files it has seen in a snapshot file (--listed-incremental).
 *
 * Files in the vault (per site):
 *   chain-<site>.json        state of the current chain: id, seq, last backup, start, folders
 *   chain-<id>.snar          tar snapshot after the last successful backup of the chain
 *   chain-<id>.snar.part     working copy during a backup; it replaces the snapshot only after
 *                            the new backup was verified, so a failed run never breaks the chain
 *
 * The snapshot holds file names, sizes and times (no file contents). It stays unencrypted,
 * because the server needs it for the next backup also in public key mode, where it cannot
 * decrypt anything; the vault and the file are only readable by the PHP user.
 *
 * Every chain member records {id, seq} in its authenticated backup header.
 */
final class Chain
{
    public function __construct(private readonly string $vaultPath)
    {
    }

    private function statePath(): string
    {
        return $this->vaultPath . DIRECTORY_SEPARATOR . 'chain-' . substr(hash('sha256', BackupCrypto::siteId()), 0, 12) . '.json';
    }

    private function snarPath(string $id): string
    {
        return $this->vaultPath . DIRECTORY_SEPARATOR . 'chain-' . $id . '.snar';
    }

    /**
     * @return array{id:string,seq:int,last:string,started:int,members:list<string>}|null
     */
    public function state(): ?array
    {
        $raw = @file_get_contents($this->statePath());
        $s = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($s) || !preg_match('/^[0-9a-f]{16}$/', (string) ($s['id'] ?? ''))) return null;
        return [
            'id'      => (string) $s['id'],
            'seq'     => (int) ($s['seq'] ?? 0),
            'last'    => (string) ($s['last'] ?? ''),
            'started' => (int) ($s['started'] ?? 0),
            'members' => array_values(array_map('strval', (array) ($s['members'] ?? []))),
        ];
    }

    /**
     * Plans the next files backup.
     *
     * $incremental: continue the current chain when possible; otherwise (or for a full files
     * backup) a new chain starts. $reason says why a requested increment became a full backup.
     *
     * @param array{root:string,members:list<string>,multi:bool} $layout
     * @return array{id:string,seq:int,snar:string,reason:string}
     */
    public function begin(bool $incremental, array $layout, int $fullAfterDays): array
    {
        $reason = '';
        $s = $this->state();
        if ($incremental) {
            $reason = match (true) {
                $s === null => 'no current chain (first incremental run, or the chain was reset)',
                !is_file($this->snarPath($s['id'])) => 'the snapshot of the current chain is missing',
                $s['last'] === '' || !is_file($this->vaultPath . DIRECTORY_SEPARATOR . $s['last']) => 'the last backup of the chain was deleted',
                !$this->complete($s['last']) => 'a backup of the current chain was deleted',
                $s['members'] !== $layout['members'] => 'the folders of the site changed',
                $fullAfterDays > 0 && time() - $s['started'] > $fullAfterDays * DAY_IN_SECONDS => 'the chain is older than ' . $fullAfterDays . ' days',
                default => '',
            };
        }
        $work = $this->vaultPath . DIRECTORY_SEPARATOR . 'chain-work.snar.part';
        @unlink($work);
        if ($incremental && $reason === '' && $s !== null) {
            // Work on a copy: the real snapshot changes only after a verified backup
            if (!@copy($this->snarPath($s['id']), $work)) {
                $reason = 'the snapshot could not be copied';
            } else {
                @chmod($work, 0600);
                return ['id' => $s['id'], 'seq' => $s['seq'] + 1, 'snar' => $work, 'reason' => ''];
            }
        }
        return ['id' => bin2hex(random_bytes(8)), 'seq' => 0, 'snar' => $work, 'reason' => $reason];
    }

    /**
     * After a verified backup: the working snapshot becomes the chain snapshot and the state
     * file is replaced atomically. Snapshots of older chains are no longer needed.
     *
     * If any step fails, the chain is invalidated (state and snapshots removed) and an
     * exception is thrown: continuing with a snapshot that does not match the stored state
     * could produce increments that miss files. The next files backup then starts a new chain.
     *
     * @param array{id:string,seq:int,snar:string} $plan
     * @param array{members:list<string>} $layout
     */
    public function commit(array $plan, string $backupName, array $layout): void
    {
        $target = $this->snarPath($plan['id']);
        $old = $this->state();
        $state = (string) wp_json_encode([
            'id'      => $plan['id'],
            'seq'     => $plan['seq'],
            'last'    => $backupName,
            'started' => $plan['seq'] === 0 ? time() : (int) ($old['started'] ?? time()),
            'members' => $layout['members'],
        ]);
        $tmpState = $this->statePath() . '.part';

        $ok = is_file($plan['snar']) && @rename($plan['snar'], $target);
        if ($ok) {
            @chmod($target, 0600);
            // Atomic state update: write a temporary file completely, then rename it
            $written = @file_put_contents($tmpState, $state, LOCK_EX);
            $ok = $written === strlen($state) && @chmod($tmpState, 0600) && @rename($tmpState, $this->statePath());
        }
        if (!$ok) {
            @unlink($tmpState);
            $this->invalidate();
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new \RuntimeException('The chain state could not be saved in the vault (' . $backupName . ' itself is complete and verified). The chain was reset: the next files backup will be a full backup. Check free space and permissions of the vault.');
        }
        foreach (glob($this->vaultPath . DIRECTORY_SEPARATOR . 'chain-*.snar') ?: [] as $snar) {
            if ($snar !== $target) @unlink($snar);
        }
    }

    /**
     * Forgets the current chain: removes the state file and all snapshots. Existing backups
     * stay in the vault and can still be restored; the next files backup starts a new chain.
     */
    public function invalidate(): void
    {
        @unlink($this->statePath());
        foreach (glob($this->vaultPath . DIRECTORY_SEPARATOR . 'chain-*.snar*') ?: [] as $snar) {
            @unlink($snar);
        }
    }

    /** True when every backup up to $last is still in the vault. */
    private function complete(string $last): bool
    {
        try {
            self::restoreList($this->vaultPath, $last);
            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /** Throws away the working snapshot of a failed backup. */
    public function abort(array $plan): void
    {
        @unlink($plan['snar']);
    }

    /** Current chain id ('' without chain); its backups must never be deleted by retention. */
    public function currentId(): string
    {
        return $this->state()['id'] ?? '';
    }

    /**
     * Backups needed to restore $name: the full backup of its chain and every increment up to
     * it, in order. A single entry for backups without chain.
     *
     * @return list<array{name:string,path:string,seq:int}>
     */
    public static function restoreList(string $vaultPath, string $name): array
    {
        $path = $vaultPath . DIRECTORY_SEPARATOR . $name;
        $header = BackupCrypto::readHeader($path);
        $chain = $header['chain'] ?? null;
        if (!is_array($chain) || !isset($chain['id'])) {
            return [['name' => $name, 'path' => $path, 'seq' => 0]];
        }
        $id = (string) $chain['id'];
        $upTo = (int) ($chain['seq'] ?? 0);
        $bySeq = [];
        foreach (BackupFile::all($vaultPath) as $b) {
            $c = $b['header']['chain'] ?? null;
            if (!is_array($c) || (string) ($c['id'] ?? '') !== $id) continue;
            $seq = (int) ($c['seq'] ?? -1);
            if ($seq >= 0 && $seq <= $upTo) $bySeq[$seq] = ['name' => $b['name'], 'path' => $b['path'], 'seq' => $seq];
        }
        $missing = [];
        for ($i = 0; $i <= $upTo; $i++) {
            if (!isset($bySeq[$i])) $missing[] = $i === 0 ? 'full backup' : '#' . $i;
        }
        if ($missing !== []) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new \RuntimeException('The backup chain ' . $id . ' is incomplete, missing: ' . implode(', ', $missing) . '. Restore an earlier backup of the chain or a full backup.');
        }
        ksort($bySeq);
        return array_values($bySeq);
    }
}
