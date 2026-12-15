<?php
declare(strict_types=1);

namespace Bakkuappu\Remote;

use Bakkuappu\Support\Process;
use RuntimeException;

/**
 * SSH target (own server, storage box) through the system tools rsync or sftp, like tar and
 * mariadb-dump: fast, resumable, no PHP extension needed.
 *
 *   rsync  (default) keeps interrupted transfers (--partial) and checks every file with a
 *          checksum after the transfer; needs rsync on both sides.
 *   sftp   for servers without rsync; resumes a partial upload with "put -a".
 *
 * Authentication only with a key file (BatchMode, no passwords), host keys are checked
 * strictly against known_hosts (create it once with ssh-keyscan). The target folder must
 * exist. Bakkuappu never deletes anything on the target.
 */
final class SftpTarget implements Target
{
    private string $host;
    private int $port;
    private string $user;
    private string $path;
    private string $keyFile;
    private string $knownHosts;
    private string $method;

    /**
     * @param array<string,mixed> $c
     */
    public function __construct(array $c)
    {
        foreach (['host', 'user', 'path', 'key_file'] as $need) {
            if (!isset($c[$need]) || !is_string($c[$need]) || trim($c[$need]) === '') {
                throw new RuntimeException('"' . $need . '" is missing.');
            }
        }
        $this->host = trim((string) $c['host']);
        $this->user = trim((string) $c['user']);
        if (!preg_match('/^[A-Za-z0-9._:\[\]-]+$/', $this->host) || !preg_match('/^[A-Za-z0-9._-]+$/', $this->user)) {
            throw new RuntimeException('"host" or "user" contains characters that are not allowed.');
        }
        $this->port = max(1, min(65535, (int) ($c['port'] ?? 22)));
        $this->path = rtrim(trim((string) $c['path']), '/');
        $this->keyFile = trim((string) $c['key_file']);
        $this->knownHosts = trim((string) ($c['known_hosts'] ?? ''));
        $this->method = ($c['method'] ?? 'rsync') === 'sftp' ? 'sftp' : 'rsync';
        if (!@is_readable($this->keyFile)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('key file not readable for the PHP user: ' . $this->keyFile);
        }
        if ($this->knownHosts !== '' && !@is_readable($this->knownHosts)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('known_hosts not readable for the PHP user: ' . $this->knownHosts);
        }
        foreach ($this->method === 'rsync' ? ['rsync', 'ssh'] : ['sftp'] as $tool) {
            if (Process::which($tool) === null) throw new RuntimeException($tool . ' was not found on the system.');
        }
    }

    public function id(): string
    {
        return 'sftp';
    }

    public function label(): string
    {
        return strtoupper($this->method) . ' ' . $this->user . '@' . $this->host . ':' . $this->path . ($this->port !== 22 ? ' (port ' . $this->port . ')' : '');
    }

    // ---------------------------------------------------------------- helpers

    /** @return list<string> ssh options shared by ssh and sftp */
    private function sshOptions(): array
    {
        $o = ['-i', $this->keyFile, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=30', '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=6'];
        if ($this->knownHosts !== '') array_push($o, '-o', 'UserKnownHostsFile=' . $this->knownHosts);
        return $o;
    }

    private function remote(string $name = ''): string
    {
        return $this->user . '@' . $this->host . ':' . ($name === '' ? $this->path . '/' : $this->path . '/' . $name);
    }

    /**
     * Runs a command (arguments escaped) and returns its output; throws with the output on
     * failure.
     *
     * @param list<string> $args
     * @return list<string>
     */
    private function run(array $args, string $what, ?string $stdinFile = null): array
    {
        $line = implode(' ', array_map('escapeshellarg', $args)) . ($stdinFile !== null ? ' < ' . escapeshellarg($stdinFile) : '') . ' 2>&1';
        $r = Process::capture($line);
        if ($r === null) throw new RuntimeException($what . ': external programs cannot be started (proc_open and exec are disabled).');
        if ($r[0] !== 0) {
            $msg = trim(implode(' ', array_slice($r[1], -4)));
            if (str_contains($msg, 'Host key verification failed') || str_contains($msg, 'No ED25519 host key') || str_contains($msg, 'host key for')) {
                $msg .= ' - add the host key once: ssh-keyscan -p ' . $this->port . ' ' . $this->host . ' >> ' . ($this->knownHosts !== '' ? $this->knownHosts : '~/.ssh/known_hosts');
            }
            if ((str_contains($msg, 'No such file or directory') && !str_contains($msg, 'stat remote')) || str_contains($msg, 'change_dir')) {
                $msg .= ' - does the target folder "' . $this->path . '" exist? Bakkuappu does not create it.';
            }
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException($what . ' failed (exit ' . $r[0] . '): ' . $msg);
        }
        return $r[1];
    }

    /** @return list<string> rsync with ssh transport */
    private function rsync(): array
    {
        $ssh = implode(' ', array_map('escapeshellarg', array_merge(['ssh', '-p', (string) $this->port], $this->sshOptions())));
        // --protect-args: names with spaces reach the remote side unchanged
        return [(string) Process::which('rsync'), '--protect-args', '--timeout=600', '-e', $ssh];
    }

    /** Runs sftp commands in batch mode (one command per line). */
    private function sftp(string $commands, string $what): array
    {
        $batch = (string) wp_tempnam('bakkuappu-sftp');
        file_put_contents($batch, $commands);
        try {
            return $this->run(array_merge([(string) Process::which('sftp'), '-P', (string) $this->port], $this->sshOptions(), ['-b', '-', $this->user . '@' . $this->host]), $what, $batch);
        } finally {
            @unlink($batch);
        }
    }

    private static function q(string $path): string
    {
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $path) . '"';
    }

    // ---------------------------------------------------------------- Target

    public function upload(string $path, string $name, callable $log): void
    {
        $start = microtime(true);
        if ($this->method === 'rsync') {
            // --partial keeps an interrupted transfer, the next run continues it;
            // rsync checks the whole file with a checksum after the transfer
            $this->run(array_merge($this->rsync(), ['--partial', '--chmod=F600', $path, $this->remote($name)]), 'Upload of ' . $name);
        } else {
            // OpenSSH's "put -a" fails when the remote file does not exist yet, so resume
            // only a partial upload and start a new one otherwise
            $size = (int) filesize($path);
            $have = $this->listFiles()[$name] ?? -1;
            if ($have === $size) {
                $log('  ' . $name . ': already complete on the target.');
                return;
            }
            $cmd = ($have > 0 && $have < $size) ? 'put -a ' : 'put ';
            if ($cmd === 'put -a ') $log('  ' . $name . ': continuing an interrupted upload (' . size_format($have) . ' already there).');
            $this->sftp($cmd . self::q($path) . ' ' . self::q($this->path . '/' . $name) . "\n", 'Upload of ' . $name);
        }
        $size = (int) filesize($path);
        $remote = $this->listFiles()[$name] ?? -1;
        if ($remote !== $size) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            throw new RuntimeException('Check of ' . $name . ' failed: ' . $remote . ' bytes on the target, ' . $size . ' bytes local.');
        }
        $secs = max(0.001, microtime(true) - $start);
        $log(sprintf('  %s: %.1f MB in %.0f s (%.1f MB/s)', $name, $size / 1048576, $secs, $size / 1048576 / $secs));
    }

    public function listFiles(): array
    {
        $out = [];
        if ($this->method === 'rsync') {
            foreach ($this->run(array_merge($this->rsync(), ['--list-only', $this->remote()]), 'Listing the target') as $line) {
                // -rw------- 1,234,567 2026/12/15 05:00:00 name
                if (preg_match('#^-\S+\s+([\d,.]+)\s+\S+\s+\S+\s+(.+)$#', $line, $m)) {
                    $out[$m[2]] = (int) str_replace([',', '.'], '', $m[1]);
                }
            }
        } else {
            foreach ($this->sftp('ls -ln ' . self::q($this->path) . "\n", 'Listing the target') as $line) {
                // -rw-------    ? 1001 1001 1234567 Dec 15 05:00 /path/name
                if (preg_match('#^-\S+\s+\S+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(.+)$#', $line, $m)) {
                    $out[basename($m[2])] = (int) $m[1];
                }
            }
        }
        return $out;
    }

    public function download(string $name, string $dest): void
    {
        $tmp = $dest . '.part';
        if ($this->method === 'rsync') {
            $this->run(array_merge($this->rsync(), [$this->remote($name), $tmp]), 'Download of ' . $name);
        } else {
            $this->sftp('get ' . self::q($this->path . '/' . $name) . ' ' . self::q($tmp) . "\n", 'Download of ' . $name);
        }
        if (!@rename($tmp, $dest)) {
            @unlink($tmp);
            throw new RuntimeException('Downloaded file could not be moved into the vault: ' . $name);
        }
    }

    public function putText(string $name, string $content): void
    {
        $tmp = (string) wp_tempnam('bakkuappu-meta');
        file_put_contents($tmp, $content);
        try {
            if ($this->method === 'rsync') {
                $this->run(array_merge($this->rsync(), ['--chmod=F600', $tmp, $this->remote($name)]), 'Upload of ' . $name);
            } else {
                $this->sftp('put ' . self::q($tmp) . ' ' . self::q($this->path . '/' . $name) . "\n", 'Upload of ' . $name);
            }
        } finally {
            @unlink($tmp);
        }
    }

    public function getText(string $name): string
    {
        $tmp = (string) wp_tempnam('bakkuappu-meta');
        try {
            @unlink($tmp);
            $this->download($name, $tmp);
            return (string) file_get_contents($tmp);
        } finally {
            @unlink($tmp);
        }
    }
}
