<?php
declare(strict_types=1);

namespace Bakkuappu\Service;

use Bakkuappu\Crypt\BackupCrypto;
use Bakkuappu\Database\DbDumper;
use Bakkuappu\Database\DbRestorer;
use Bakkuappu\Remote\RemoteConfig;
use Bakkuappu\Remote\RemoteSync;
use Bakkuappu\Storage\BackupFile;
use Bakkuappu\Storage\Chain;
use Bakkuappu\Storage\DiskSpace;
use Bakkuappu\Storage\Retention;
use Bakkuappu\Storage\FileLayout;
use Bakkuappu\Storage\FilePacker;
use Bakkuappu\Storage\FileRestorer;
use Bakkuappu\Support\JobLog;
use Bakkuappu\Support\Settings;
use RuntimeException;

/**
 * Backup, verify and restore steps. Used by the WP-CLI commands (also when started from the
 * admin or the schedule, which run WP-CLI in the background).
 */
final class BackupService
{
    public function __construct(
        private readonly string $vaultPath,
        private readonly BackupCrypto $crypto,
        private readonly JobLog $job
    ) {
    }

    /**
     * @return list<string> created file names
     */
    public function backup(string $type, string $label = ''): array
    {
        $created = [];
        $withFiles = in_array($type, ['files', 'full', 'incremental'], true);

        // Plan the files chain first: whether an incremental run can really continue the
        // chain decides how much space is needed (it may turn into a full files backup).
        // Safety backups before a restore stay outside every chain.
        $chainStore = new Chain($this->vaultPath);
        $layout = $withFiles ? FileLayout::current() : null;
        $plan = null;
        if ($withFiles && $label !== 'prerestore') {
            $plan = $chainStore->begin($type === 'incremental', $layout, Settings::get()['inc_full_days']);
            if ($type === 'incremental' && $plan['seq'] === 0) {
                $this->job->log('Incremental backup not possible (' . $plan['reason'] . '): a full files backup starts a new chain.');
            }
        }

        try {
            $kinds = [];
            if ($type === 'db' || $type === 'full') $kinds[] = 'db';
            if ($withFiles) $kinds[] = $plan !== null && $plan['seq'] > 0 ? 'files-inc' : 'files';
            $this->checkSpace($kinds);

            if ($type === 'db' || $type === 'full') {
                $this->job->log('Creating the database dump and encrypting it directly ...');
                $name = BackupFile::name('db', $label);
                $start = microtime(true);
                $streamKey = (new DbDumper())->dumpEncrypted($this->vaultPath . DIRECTORY_SEPARATOR . $name, $this->crypto, $this->vaultPath);
                $this->job->addFile($name);
                $created[] = $name;
                $this->job->log(sprintf('Database backed up: %s (%s, %.1f s)', $name, size_format((int) filesize($this->vaultPath . DIRECTORY_SEPARATOR . $name)), microtime(true) - $start));
                $this->verifyCreated($name, $streamKey);
            }
            if ($withFiles) {
                $what = $plan !== null && $plan['seq'] > 0 ? 'changes since the last files backup (chain ' . $plan['id'] . ', #' . $plan['seq'] . ')' : implode(', ', FileLayout::paths($layout));
                $this->job->log('Packing ' . $what . ' and encrypting it directly ...');
                $name = BackupFile::name('files', $label);
                $start = microtime(true);
                $streamKey = (new FilePacker())->packAndEncrypt($layout, $this->vaultPath . DIRECTORY_SEPARATOR . $name, $this->crypto, Settings::get()['excludes'], $this->vaultPath, $plan);
                $this->job->addFile($name);
                $created[] = $name;
                $this->job->log(sprintf('Files backed up: %s (%s, %.1f s)', $name, size_format((int) filesize($this->vaultPath . DIRECTORY_SEPARATOR . $name)), microtime(true) - $start));
                $this->verifyCreated($name, $streamKey);
            }
        } catch (\Throwable $e) {
            // The chain snapshot stays as it was: a failed run never changes the chain
            if ($plan !== null) $chainStore->abort($plan);
            throw $e;
        }
        // Throws (and resets the chain) if the snapshot or the state cannot be saved
        if ($plan !== null) $chainStore->commit($plan, $name, $layout);

        // Offsite copies (new backup and anything still missing) before the local retention:
        // if the upload fails, no local backup is deleted in this run
        if ($label !== 'prerestore') {
            $this->uploadOffsite();
        }

        // Only after everything succeeded: old backups are never deleted for a failed one
        foreach (Retention::apply($this->vaultPath, $created) as $old) {
            $this->job->log('Retention: old backup deleted: ' . $old);
        }
        return $created;
    }

    /**
     * Uploads all backups that are not on the configured targets yet (when enabled in the
     * settings). Throws when an upload failed; the backups in the vault are complete.
     */
    public function uploadOffsite(bool $force = false): void
    {
        if (!$force && Settings::get()['remote_upload'] !== 'on') return;
        $targets = RemoteConfig::targets();
        foreach (RemoteConfig::problems() as $problem) {
            $this->job->log('Offsite target not usable: ' . $problem);
        }
        if ($targets === []) {
            if ($force || RemoteConfig::problems() !== []) throw new RuntimeException('No usable offsite target is configured (BAKKUAPPU_S3 or BAKKUAPPU_SFTP in the secrets file).');
            return;
        }
        $errors = (new RemoteSync($this->vaultPath))->uploadPending($targets, fn (string $l) => $this->job->log($l));
        if ($errors !== []) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('The backup in the vault is complete, but the offsite copy failed (the next job tries again): ' . implode(' | ', $errors));
        }
        $this->job->log('Offsite copies are up to date (' . implode(', ', array_map(static fn ($t) => $t->label(), $targets)) . ').');
    }

    /**
     * Stops before the backup when the free space in the vault is clearly too small.
     *
     * @param list<string> $kinds
     */
    private function checkSpace(array $kinds): void
    {
        $needed = 0;
        $free = null;
        foreach ($kinds as $kind) {
            $c = DiskSpace::check($this->vaultPath, $kind);
            $free = $c['free'];
            if ($c['needed'] === null) {
                $this->job->log('Disk space: size of the ' . match ($kind) { 'db' => 'database', 'files-inc' => 'incremental files', default => 'files' } . ' backup could not be estimated, check skipped.');
                continue;
            }
            $needed += $c['needed'];
        }
        if ($free === null) {
            $this->job->log('Disk space: free space in the vault could not be determined, check skipped.');
            return;
        }
        if ($needed > 0 && $free < $needed) {
            throw new RuntimeException(sprintf(
                'Not enough disk space in the vault: %s free, about %s needed. Delete old backups or set up retention.',
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
                size_format($free),
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
                size_format($needed)
            ));
        }
        $this->job->log(sprintf('Disk space: %s free%s.', size_format($free), $needed > 0 ? ', about ' . size_format($needed) . ' needed' : ''));
    }

    /**
     * Decrypts a new backup completely once. A file that fails is deleted, so no broken
     * backup is left that looks fine.
     */
    private function verifyCreated(string $name, string $streamKey): void
    {
        $path = $this->vaultPath . DIRECTORY_SEPARATOR . $name;
        $start = microtime(true);
        try {
            // With the stream key of this run: works also with a public key, where the
            // server itself can no longer decrypt the backup later
            $this->crypto->verify($path, $streamKey);
        } catch (\Throwable $e) {
            wp_delete_file($path);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Verification of the new backup failed, the file was deleted: ' . $e->getMessage());
        }
        $this->job->log(sprintf('Verified: %s decrypts completely (%.1f s).', $name, microtime(true) - $start));
    }

    public function verify(string $path): void
    {
        $this->job->log('Verifying ' . basename($path) . ' (full decryption) ...');
        $start = microtime(true);
        $this->crypto->verify($path);
        $this->job->log(sprintf('Verification passed: key fits, file is complete and undamaged (%.1f s).', microtime(true) - $start));
    }

    /**
     * Restores a backup file. The file is verified completely first, so a damaged or
     * truncated backup is never half imported.
     */
    public function restore(string $path, bool $safetyBackup): void
    {
        $info = BackupFile::parse(basename($path));
        if ($info === null) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Unknown backup file: ' . basename($path));
        }
        // Format v2 carries the kind in the authenticated header: a renamed file is refused
        $header = BackupCrypto::readHeader($path);
        if (($header['format'] ?? 0) === 2 && ($header['kind'] ?? '') !== $info['kind']) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('The file name does not match the content (file says: ' . ($header['kind'] ?? '?') . '). Aborted.');
        }
        if (($header['format'] ?? 0) === 2 && ($header['site'] ?? '') !== BackupCrypto::siteId()) {
            $this->job->log('Note: the backup comes from ' . ($header['site'] ?? '?') . ', this website is ' . BackupCrypto::siteId() . '. URLs are not changed.');
        }

        // Incremental files backups need their whole chain: full backup + every increment
        $parts = $info['kind'] === 'files' ? Chain::restoreList($this->vaultPath, basename($path)) : [['name' => basename($path), 'path' => $path, 'seq' => 0]];
        if (count($parts) > 1) {
            $this->job->log('Incremental backup: restoring the chain of ' . count($parts) . ' backups (full backup + ' . (count($parts) - 1) . ' ' . (count($parts) - 1 === 1 ? 'increment' : 'increments') . ').');
        }
        foreach ($parts as $part) {
            $this->verify($part['path']);
        }
        // Files: check before anything changes that the folders of the backup exist here
        $target = $info['kind'] === 'files' ? FileLayout::restoreTarget(BackupCrypto::readHeader($parts[0]['path'])) : null;

        if ($safetyBackup) {
            $this->job->log('Safety backup of the current state before restoring ...');
            $this->backup($info['kind'], 'prerestore');
        } else {
            $this->job->log('No safety backup (explicitly disabled).');
        }

        $start = microtime(true);
        if ($info['kind'] === 'db') {
            $this->job->log('Restoring the database ...');
            (new DbRestorer())->restore($path, $this->crypto, $this->vaultPath);
            wp_cache_flush();
            $this->job->log(sprintf('Database restored (%.1f s).', microtime(true) - $start));
        } else {
            foreach ($parts as $part) {
                $this->job->log('Extracting ' . $part['name'] . ($part['seq'] > 0 ? ' (#' . $part['seq'] . ')' : '') . ' into ' . implode(', ', FileLayout::paths($target)) . ' ...');
                (new FileRestorer())->restore($part['path'], $target, $this->crypto, $this->vaultPath);
            }
            $this->job->log(sprintf('Files restored (%.1f s). Existing files were overwritten, files that are not in the backup were kept.', microtime(true) - $start));
        }
    }

    /**
     * Takes an uploaded .enc file into the vault. The kind (database or files) comes from the
     * file; a file that belongs to another key is rejected.
     */
    public static function importUpload(string $tmpFile, string $vaultPath, BackupCrypto $crypto): string
    {
        $kind = $crypto->identify($tmpFile);
        $name = BackupFile::name($kind, 'upload');
        $dest = $vaultPath . DIRECTORY_SEPARATOR . $name;
        // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found, WordPress.WP.AlternativeFunctions.rename_rename -- backup engine: chunked encrypted streams, atomic rename and restrictive permissions are not possible with WP_Filesystem; moves the uploaded backup straight into the private vault outside the web root
        if (!@move_uploaded_file($tmpFile, $dest) && !@rename($tmpFile, $dest)) {
            throw new RuntimeException('The uploaded file could not be moved into the vault.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- backup engine: chunked encrypted streams, atomic rename and restrictive permissions are not possible with WP_Filesystem
        @chmod($dest, 0600);
        return $name;
    }
}
