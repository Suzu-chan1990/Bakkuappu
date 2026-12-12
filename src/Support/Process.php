<?php
declare(strict_types=1);

namespace Bakkuappu\Support;

use RuntimeException;

/**
 * Runs an external command and connects one end as a stream:
 *  - mode "read":  the command's stdout is available as $this->stream (tar -c, mariadb-dump)
 *  - mode "write": the command's stdin is available as $this->stream (tar -x, mariadb client)
 *
 * Other output goes into a temporary file instead of a second pipe: a pipe that is only read
 * at the end can fill up (e.g. many tar warnings) and block both processes.
 */
final class Process
{
    /** @var resource */
    private $process;
    /** @var resource|null */
    public $stream;
    /** Kept for callers of 1.1.0 (read mode) */
    public $stdout;
    private string $logFile;
    private string $mode;

    /**
     * @param list<string> $command Program and arguments; no shell is involved.
     */
    public function __construct(array $command, string $tmpDir, string $mode = 'read')
    {
        $this->mode = $mode;
        $log = tempnam($tmpDir, 'bkp-err-');
        if ($log === false) {
            throw new RuntimeException('Temporary file for the error output could not be created.');
        }
        $this->logFile = $log;

        if ($mode === 'write') {
            $spec = [0 => ['pipe', 'r'], 1 => ['file', $log, 'a'], 2 => ['file', $log, 'a']];
        } else {
            // stdin is a pipe that is closed right away (no /dev/null: blocked by some open_basedir setups)
            $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', $log, 'a']];
        }

        // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found -- runs mysqldump/mysql/tar with an argument array, without a shell
        $process = proc_open($command, $spec, $pipes);
        if (!is_resource($process)) {
            wp_delete_file($log);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Process could not be started: ' . $command[0]);
        }
        $this->process = $process;

        if ($mode === 'write') {
            $this->stream = $pipes[0];
        } else {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- backup engine: chunked encrypted streams, atomic rename and restrictive permissions are not possible with WP_Filesystem
            fclose($pipes[0]);
            $this->stream = $pipes[1];
            $this->stdout = $pipes[1];
        }
    }

    /**
     * Closes the stream, waits for the process and returns [exit code, collected output].
     *
     * @return array{0:int,1:string}
     */
    public function finish(): array
    {
        if (is_resource($this->stream)) {
            if ($this->mode === 'read') {
                // Drain anything left so the process can exit
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- backup engine: chunked encrypted streams, atomic rename and restrictive permissions are not possible with WP_Filesystem
                while (!feof($this->stream) && fread($this->stream, 65536) !== false) {
                }
            }
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- backup engine: chunked encrypted streams, atomic rename and restrictive permissions are not possible with WP_Filesystem
            fclose($this->stream);
        }
        $this->stream = null;
        $this->stdout = null;
        $code = proc_close($this->process);
        $size = (int) @filesize($this->logFile);
        // Keep the end of long outputs: the error is usually at the bottom
        $err = (string) @file_get_contents($this->logFile, false, null, max(0, $size - 8192));
        wp_delete_file($this->logFile);
        return [$code, trim($err)];
    }

    /**
     * Runs a short shell command and returns [exit code, stdout lines], or null when neither
     * proc_open() nor exec() is available. proc_open() comes first: backups need it anyway, so
     * exec() is only a fallback for servers that block proc_open() but allow exec().
     * Callers escape every argument with escapeshellarg() and redirect stderr themselves.
     *
     * @return array{0:int,1:list<string>}|null
     */
    public static function capture(string $commandLine): ?array
    {
        if (function_exists('proc_open')) {
            $pipes = [];
            // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found -- short helper command, all arguments escaped by the caller
            $proc = @proc_open($commandLine, [0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
            if (is_resource($proc)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- pipes of a short helper process
                fclose($pipes[0]);
                $out = (string) stream_get_contents($pipes[1]);
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- pipes of a short helper process
                fclose($pipes[1]);
                $code = proc_close($proc);
                $lines = preg_split('/\R/', rtrim($out)) ?: [];
                return [$code, $out === '' ? [] : $lines];
            }
        }
        if (function_exists('exec')) {
            $out = [];
            $code = 1;
            // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found -- fallback when proc_open() is blocked, arguments escaped by the caller
            @exec($commandLine, $out, $code);
            return [$code, $out];
        }
        return null;
    }

    /**
     * Finds an executable in PATH. Uses the shell ("command -v") because file checks on
     * /usr/bin fail under a restrictive open_basedir, while running the program still works.
     */
    public static function which(string $name): ?string
    {
        $r = self::capture('command -v ' . escapeshellarg($name) . ' 2>/dev/null');
        return ($r !== null && $r[0] === 0 && !empty($r[1][0])) ? trim($r[1][0]) : null;
    }
}
