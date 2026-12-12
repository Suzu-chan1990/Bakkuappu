<?php
declare(strict_types=1);

namespace Bakkuappu\Storage;

use Bakkuappu\Crypt\BackupCrypto;
use Bakkuappu\Support\Process;
use RuntimeException;

/**
 * Extracts an encrypted files archive (wp-content, plus plugins/uploads kept outside it). The archive is decrypted straight into tar,
 * no unencrypted archive is written. Existing files are overwritten; files that are not in
 * the backup are left alone.
 */
readonly class FileRestorer
{
    /**
     * @param array{root:string,members:list<string>} $target from FileLayout::restoreTarget()
     */
    public function restore(string $encPath, array $target, BackupCrypto $crypto, string $tmpDir): void
    {
        $tar = Process::which('tar');
        if ($tar === null) {
            throw new RuntimeException('tar was not found on the system.');
        }
        $targetDir = $target['root'];
        foreach (FileLayout::paths($target) as $dir) {
            if (!is_dir($dir) || !wp_is_writable($dir)) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
                throw new RuntimeException('Target folder is not writable: ' . $dir);
            }
        }

        // --no-same-owner: files belong to the PHP user; GNU tar refuses ".." and absolute
        // member names by default, so nothing is written outside $targetDir.
        $process = new Process([$tar, '-x', '--no-same-owner', '-C', $targetDir], $tmpDir, 'write');
        $error = null;
        try {
            $crypto->decryptToStream($encPath, $process->stream);
        } catch (\Throwable $e) {
            $error = $e;
        }
        [$code, $output] = $process->finish();

        if ($code !== 0) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Extracting failed (code ' . $code . ')' . ($output !== '' ? ': ' . $output : '.'));
        }
        if ($error) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Extracting aborted: ' . $error->getMessage());
        }
    }
}
