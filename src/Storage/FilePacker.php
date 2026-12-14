<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use Bakkuappu\Crypt\BackupCrypto;
use Bakkuappu\Support\Process;
use RuntimeException;

readonly class FilePacker
{
    /**
     * Creates a native tar stream and pipes it through the encryption in real time.
     * No unencrypted archive is written.
     *
     * Returns the stream key (for the verification right after the backup).
     *
     * @param list<string> $excludes tar --exclude patterns
     */
    /**
     * Packs the folders of $layout (see FileLayout) and encrypts the archive while it is created.
     *
     * @param array{root:string,members:list<string>,multi:bool} $layout
     * @param list<string> $excludes patterns relative to wp-content
     * @param array{id:string,seq:int,snar:string}|null $chain incremental chain (see Chain): tar
     *        writes the snapshot and packs only what changed since the previous chain member
     */
    public function packAndEncrypt(array $layout, string $destEncFile, BackupCrypto $crypto, array $excludes = [], ?string $tmpDir = null, ?array $chain = null): string
    {
        $tar = Process::which('tar');
        if ($tar === null) {
            throw new RuntimeException('tar was not found on the system.');
        }

        $command = [$tar, '-c', '-C', $layout['root']];
        if ($chain !== null) {
            // Device numbers can change (reboot, LVM); without this, tar would pack everything again
            $command[] = '--listed-incremental=' . $chain['snar'];
            $command[] = '--no-check-device';
        }
        foreach (FileLayout::excludes($excludes, $layout) as $ex) {
            $command[] = '--exclude=' . $ex;
        }
        // The vault must never be packed into the archive (it would grow with every backup)
        $vaultExclude = self::vaultExclude($layout['root'], dirname($destEncFile));
        if ($vaultExclude !== null) {
            $command[] = '--exclude=' . $vaultExclude;
        }
        foreach ($layout['members'] as $member) {
            $command[] = $member;
        }
        $meta = ['kind' => 'files'];
        if ($layout['multi']) $meta['layout'] = ['members' => $layout['members']];
        if ($chain !== null) $meta['chain'] = ['id' => $chain['id'], 'seq' => $chain['seq']];

        $process = new Process($command, $tmpDir ?? dirname($destEncFile));
        try {
            $streamKey = $crypto->encryptToPath($process->stream, $destEncFile, $meta);
        } catch (\Throwable $e) {
            $process->finish();
            throw $e;
        }
        [$exitCode, $stderr] = $process->finish();

        // Exit code 1 = "some files changed while being read" (GNU tar); the archive is still usable
        if ($exitCode !== 0 && $exitCode !== 1) {
            if (file_exists($destEncFile)) wp_delete_file($destEncFile);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('System tar error (code ' . $exitCode . '): ' . $stderr);
        }
        return $streamKey;
    }

    /**
     * tar pattern ("./uploads/bakkuappu") for a vault inside $sourceDir, or null when the
     * vault lies elsewhere.
     */
    public static function vaultExclude(string $sourceDir, string $vaultDir): ?string
    {
        $src = rtrim(str_replace('\\', '/', (string) (@realpath($sourceDir) ?: $sourceDir)), '/') . '/';
        $vault = rtrim(str_replace('\\', '/', (string) (@realpath($vaultDir) ?: $vaultDir)), '/');
        if (!str_starts_with($vault . '/', $src) || $vault . '/' === $src) return null;
        return './' . substr($vault, strlen($src));
    }
}
