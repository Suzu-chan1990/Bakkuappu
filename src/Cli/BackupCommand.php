<?php
declare(strict_types=1);

namespace Bakkuappu\Cli;

use Bakkuappu\Integration\Api;
use WP_CLI;
use WP_CLI_Command;
use Bakkuappu\Crypt\BackupCrypto;
use Bakkuappu\Crypt\KeyRing;
use Bakkuappu\Crypt\PQ;
use Bakkuappu\Crypt\Shares;
use Bakkuappu\Remote\RemoteConfig;
use Bakkuappu\Remote\RemoteSync;
use Bakkuappu\Crypt\StreamCipher;
use Bakkuappu\Service\BackupService;
use Bakkuappu\Storage\BackupFile;
use Bakkuappu\Storage\VaultManager;
use Bakkuappu\Support\BackupTypes;
use Bakkuappu\Support\JobLog;
use Bakkuappu\Support\Notifier;
use Throwable;

/**
 * Encrypted backups and restores.
 */
class BackupCommand extends WP_CLI_Command
{
    private function ring(): KeyRing
    {
        $ring = KeyRing::get();
        foreach ($ring->problems() as $p) WP_CLI::warning($p);
        return $ring;
    }

    private function requireBackupKey(KeyRing $ring): void
    {
        if (!$ring->canBackup()) {
            WP_CLI::error('No key for backups: BAKKUAPPU_MASTER_KEY or BAKKUAPPU_PUBLIC_KEY is missing (' . (KeyRing::secretsFile() !== '' ? 'secrets file ' . KeyRing::secretsFile() : 'BAKKUAPPU_SECRETS_FILE is not set') . ', or as a constant in wp-config.php).');
        }
    }

    /**
     * Private key for backups made with the public key: --private-key-file, the environment
     * variable BAKKUAPPU_PRIVATE_KEY, or a hidden prompt. Never as a plain argument, because
     * arguments are visible in the process list. Throws, so that inside a job the error is
     * written to the job log (and shown in the admin).
     */
    private function loadPrivateKey(KeyRing $ring, array $assoc, bool $needed): void
    {
        $hex = '';
        $file = (string) ($assoc['private-key-file'] ?? '');
        if ($file !== '') {
            $hex = trim((string) @file_get_contents($file));
            // Temporary key files written by the admin are removed right after reading
            if (preg_match('/^bkp-pk-[0-9a-f]{16}\.tmp$/', basename($file))) wp_delete_file($file);
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- exception text, escaped where it is shown (esc_html in the admin, plain text in WP-CLI)
            if ($hex === '') throw new \RuntimeException('Private key file not readable: ' . $file);
        } elseif (($env = getenv('BAKKUAPPU_PRIVATE_KEY')) !== false && $env !== '') {
            $hex = $env;
        } elseif ($needed && function_exists('posix_isatty') && @posix_isatty(STDIN)) {
            WP_CLI::out('Private key (input is hidden): ');
            @system('stty -echo');
            $hex = trim((string) fgets(STDIN));
            @system('stty echo');
            WP_CLI::line();
        }
        if ($hex === '') {
            if ($needed) throw new \RuntimeException('This backup needs the private key: --private-key-file=<file> or the environment variable BAKKUAPPU_PRIVATE_KEY.');
            return;
        }
        $ring->setPrivateKey($hex);
        WP_CLI::log('Private key loaded (used for this job only).');
    }

    private static function isSealed(string $path): bool
    {
        $h = BackupCrypto::readHeader($path);
        return ($h['format'] ?? 0) === 2 && in_array($h['mode'] ?? '', ['sealed', 'pq'], true);
    }

    private function vault(): string
    {
        $vm = new VaultManager();
        try {
            $path = $vm->ensureVaultExists();
        } catch (Throwable $e) {
            WP_CLI::error($e->getMessage());
        }
        if ($vm->isInsideWebRoot($path)) {
            WP_CLI::warning('The vault is inside the web root (' . $path . '). Recommended: set BAKKUAPPU_VAULT_PATH in wp-config.php to a folder outside the web root.');
        }
        return $path;
    }

    /**
     * Runs $work as a logged job (lock, log file, e-mail).
     */
    private function job(string $kind, string $detail, array $assoc, callable $work, ?KeyRing $ring = null): void
    {
        $vault = $this->vault();
        $ring = $ring ?? $this->ring();
        $trigger = in_array($assoc['trigger'] ?? '', ['admin', 'schedule', 'integration'], true) ? $assoc['trigger'] : 'cli';

        $log = new JobLog($vault, fn(string $line) => WP_CLI::log($line));
        if (!$log->start($kind, $detail, $trigger)) {
            WP_CLI::error('A Bakkuappu job is already running. Please wait until it has finished.');
        }
        // Reason given by the plugin that requested the job (see Integration\Api)
        $reason = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string) ($assoc['reason'] ?? '')));
        if ($reason !== '') $log->log('Requested by ' . substr($reason, 0, 200));
        try {
            $service = new BackupService($vault, new BackupCrypto($ring), $log);
            $summary = (string) $work($service, $vault);
            $job = $log->finish(true, $summary);
            Notifier::jobFinished($job);
            Api::jobFinished($job);
            WP_CLI::success($summary);
        } catch (Throwable $e) {
            $log->log('ERROR: ' . $e->getMessage());
            $job = $log->finish(false, $e->getMessage());
            Notifier::jobFinished($job);
            Api::jobFinished($job);
            WP_CLI::error($e->getMessage());
        }
    }

    /**
     * Resolves --file: a file name in the vault, or (CLI only) a path to an .enc file.
     */
    private function resolveFile(string $vault, string $file): string
    {
        if ($file === '') WP_CLI::error('Please specify a backup file with --file=<file>.');
        $path = BackupFile::resolve($vault, $file);
        if ($path === null && is_file($file) && BackupFile::parse(basename($file)) !== null) {
            $path = $file;
        }
        if ($path === null) {
            WP_CLI::error('Backup file not found (name from "wp bakkuappu list" or path to a Bakkuappu .enc file): ' . $file);
        }
        return $path;
    }

    /**
     * Creates an encrypted backup.
     *
     * ## OPTIONS
     *
     * [--type=<type>]
     * : full, db, files or incremental (files changed since the previous files backup; the first run is a full files backup).
     * ---
     * default: full
     * options:
     *   - full
     *   - db
     *   - files
     *   - incremental
     * ---
     *
     * [--trigger=<trigger>]
     * : Internal: admin, schedule or integration.
     *
     * [--reason=<reason>]
     * : Internal: why another plugin requested the backup (shown in the job log).
     */
    public function run(array $args, array $assoc_args): void
    {
        $type = (string) ($assoc_args['type'] ?? 'full');
        if (!BackupTypes::isValid($type)) {
            WP_CLI::error('Unknown type "' . $type . '". Allowed: ' . implode(', ', BackupTypes::ALL) . '.');
        }
        $label = ($assoc_args['trigger'] ?? '') === 'schedule' ? 'schedule' : '';
        $this->requireBackupKey($this->ring());
        $this->job('backup', $type, $assoc_args, function (BackupService $s) use ($type, $label) {
            $files = $s->backup($type, $label);
            return 'Backup finished (' . $type . '): ' . implode(', ', $files);
        });
    }

    /**
     * Restores a backup (database or files, detected from the file name). Files: wp-content,
     * plus plugin and upload folders kept outside it.
     * The file is verified completely before anything is changed.
     *
     * ## OPTIONS
     *
     * --file=<file>
     * : File name from "wp bakkuappu list" or path to an .enc file.
     *
     * [--[no-]safety-backup]
     * : Back up the current state first (default). --no-safety-backup skips it.
     *
     * [--private-key-file=<file>]
     * : File with the private key (only for backups made with the public key).
     *
     * [--yes]
     * : Do not ask for confirmation.
     *
     * [--trigger=<trigger>]
     * : Internal: admin.
     */
    public function restore(array $args, array $assoc_args): void
    {
        $vault = $this->vault();
        $path = $this->resolveFile($vault, (string) ($assoc_args['file'] ?? ''));
        $info = BackupFile::parse(basename($path));
        $safety = (bool) \WP_CLI\Utils\get_flag_value($assoc_args, 'safety-backup', true);
        $ring = $this->ring();
        if ($safety) $this->requireBackupKey($ring);
        $sealed = self::isSealed($path);

        $header = BackupCrypto::readHeader($path);
        $otherSite = ($header['format'] ?? 0) === 2 && ($header['site'] ?? '') !== BackupCrypto::siteId();

        WP_CLI::confirm(sprintf(
            'Really restore %s from %s? The current state will be overwritten%s.%s',
            $info['kind'] === 'db' ? 'the database' : 'the files (' . implode(', ', array_map('basename', \Bakkuappu\Storage\FileLayout::paths(\Bakkuappu\Storage\FileLayout::current()))) . ')',
            basename($path),
            $safety ? ' (a safety backup is created first)' : ' (WITHOUT safety backup)',
            $otherSite ? ' WARNING: the backup comes from ' . $header['site'] . ', not from this website.' : ''
        ), $assoc_args);

        $this->job('restore', basename($path), $assoc_args, function (BackupService $s) use ($path, $safety, $ring, $assoc_args, $sealed) {
            $this->loadPrivateKey($ring, $assoc_args, $sealed);
            $s->restore($path, $safety);
            return 'Restore finished: ' . basename($path);
        }, $ring);
    }

    /**
     * Decrypts a backup completely without writing anything (key, completeness, damage).
     *
     * ## OPTIONS
     *
     * --file=<file>
     * : File name from "wp bakkuappu list" or path to an .enc file.
     *
     * [--private-key-file=<file>]
     * : File with the private key (only for backups made with the public key).
     *
     * [--trigger=<trigger>]
     * : Internal: admin.
     */
    public function verify(array $args, array $assoc_args): void
    {
        $vault = $this->vault();
        $path = $this->resolveFile($vault, (string) ($assoc_args['file'] ?? ''));
        $ring = $this->ring();
        $sealed = self::isSealed($path);
        $this->job('verify', basename($path), $assoc_args, function (BackupService $s) use ($path, $ring, $assoc_args, $sealed) {
            $this->loadPrivateKey($ring, $assoc_args, $sealed);
            $s->verify($path);
            return 'Verification passed: ' . basename($path);
        }, $ring);
    }

    /**
     * Lists the backups in the vault.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : table, json, csv
     * ---
     * default: table
     * ---
     */
    public function list(array $args, array $assoc_args): void
    {
        $rows = [];
        foreach (BackupFile::all($this->vault()) as $b) {
            $h = $b['header'] ?? [];
            $rows[] = [
                'name'   => $b['name'],
                'type'   => $b['kind'],
                'date'   => wp_date('Y-m-d H:i:s', $b['time']),
                'label'  => $b['label'] ?: 'manual',
                'size'   => size_format($b['size']),
                'format' => ($h['format'] ?? 0) === 2 ? match ($h['mode'] ?? '') { 'pq' => 'v3 post-quantum', 'sealed' => 'v2 public-key', default => 'v2 symmetric' } : 'v1',
                'key_id' => (string) ($h['key_id'] ?? ''),
                'site'   => (string) ($h['site'] ?? ''),
                'chain'  => isset($h['chain']['id']) ? $h['chain']['id'] . ' ' . ((int) $h['chain']['seq'] === 0 ? 'full' : '#' . (int) $h['chain']['seq']) : '',
            ];
        }
        \WP_CLI\Utils\format_items($assoc_args['format'] ?? 'table', $rows, ['name', 'type', 'date', 'label', 'size', 'chain', 'format', 'key_id', 'site']);
    }

    /**
     * Deletes a backup from the vault.
     *
     * ## OPTIONS
     *
     * --file=<file>
     * : File name from "wp bakkuappu list".
     *
     * [--yes]
     * : Do not ask for confirmation.
     */
    public function delete(array $args, array $assoc_args): void
    {
        $vault = $this->vault();
        $path = BackupFile::resolve($vault, (string) ($assoc_args['file'] ?? ''));
        if ($path === null) WP_CLI::error('Backup file not found in the vault.');
        WP_CLI::confirm('Really delete backup ' . basename($path) . '?', $assoc_args);
        wp_delete_file($path);
        if (file_exists($path)) WP_CLI::error('File could not be deleted.');
        WP_CLI::success('Deleted: ' . basename($path));
    }

    /**
     * Decrypts a backup file.
     *
     * ## OPTIONS
     *
     * --file=<file>
     * : Encrypted backup (.enc).
     *
     * --out=<out>
     * : Output file (must not exist yet). Database: SQL, files: tar archive.
     *
     * [--private-key-file=<file>]
     * : File with the private key (only for backups made with the public key).
     */
    public function decrypt(array $args, array $assoc_args): void
    {
        $file = (string) ($assoc_args['file'] ?? '');
        $out = (string) ($assoc_args['out'] ?? '');

        if ($file === '' || !is_file($file)) WP_CLI::error('Source file not found.');
        if ($out === '') WP_CLI::error('Please specify an output file with --out=<file>.');
        if (file_exists($out)) WP_CLI::error('The output file already exists: ' . $out);
        $ring = $this->ring();

        WP_CLI::log('Starting decryption stream ...');
        try {
            $this->loadPrivateKey($ring, $assoc_args, self::isSealed($file));
            (new BackupCrypto($ring))->decryptToFile($file, $out);
            WP_CLI::success('File decrypted and fully verified: ' . $out);
        } catch (Throwable $e) {
            WP_CLI::error('Decryption error: ' . $e->getMessage());
        }
    }

    /**
     * Creates a new symmetric master key.
     */
    public function generate_key(): void
    {
        $key = StreamCipher::generateKey();
        WP_CLI::success('New cryptographic master key generated (key ID ' . KeyRing::id(sodium_hex2bin($key)) . ').');
        WP_CLI::log('Secrets file:  \'BAKKUAPPU_MASTER_KEY\' => \'' . $key . '\',');
        WP_CLI::log('When changing keys, move the previous key to BAKKUAPPU_OLD_KEYS, otherwise older backups can no longer be read.');
    }

    /**
     * Creates a key pair. The public key goes to the server, the private key stays with you.
     *
     * ## OPTIONS
     *
     * [--pq]
     * : Post-quantum key pair (X-Wing: X25519 + ML-KEM-768) instead of X25519. Recommended.
     *
     * [--shares]
     * : Also print the private key as three recovery shares (any two restore it).
     */
    public function generate_keypair(array $args, array $assoc_args): void
    {
        $pq = (bool) \WP_CLI\Utils\get_flag_value($assoc_args, 'pq', false);
        if ($pq) {
            if (!PQ::available()) WP_CLI::error('Post-quantum keys cannot be created here: ' . PQ::reason());
            [$secret, $public] = KeyRing::generatePqKeypair();
            WP_CLI::success('New post-quantum key pair generated (X-Wing, key ID ' . KeyRing::pqId((string) base64_decode($public, true)) . ').');
            WP_CLI::log('');
            WP_CLI::log('PUBLIC key - into the secrets file on the server:');
            WP_CLI::log('  \'BAKKUAPPU_PQ_PUBLIC_KEY\' => \'' . $public . '\',');
        } else {
            [$secret, $public] = KeyRing::generateKeypair();
            WP_CLI::success('New key pair generated (X25519, key ID ' . KeyRing::id(sodium_hex2bin($public), true) . '). For new setups, --pq is recommended.');
            WP_CLI::log('');
            WP_CLI::log('PUBLIC key - into the secrets file on the server:');
            WP_CLI::log('  \'BAKKUAPPU_PUBLIC_KEY\' => \'' . $public . '\',');
        }
        WP_CLI::log('');
        WP_CLI::log('PRIVATE key - do NOT store it on the server (e.g. password manager):');
        WP_CLI::log('  ' . $secret);
        if (\WP_CLI\Utils\get_flag_value($assoc_args, 'shares', false)) {
            WP_CLI::log('');
            WP_CLI::log('Recovery shares of the private key (any two restore it, one alone reveals nothing):');
            foreach (Shares::create($pq ? 'P' : 'S', sodium_hex2bin($secret)) as $x => $text) {
                WP_CLI::log('  ' . $x . ': ' . $text);
            }
        }
        WP_CLI::log('');
        WP_CLI::log('Without the private key, the new backups cannot be restored.');
    }

    /**
     * Splits a key into three recovery shares (any two restore it, one alone reveals nothing).
     *
     * Without --type, the master key from the secrets file / wp-config.php is split. For a
     * private key (which is not on the server), give it with --private-key-file, the
     * environment variable BAKKUAPPU_PRIVATE_KEY or the hidden prompt.
     *
     * ## OPTIONS
     *
     * [--type=<type>]
     * : master, pq (post-quantum private key) or x25519 (X25519 private key).
     * ---
     * default: master
     * options:
     *   - master
     *   - pq
     *   - x25519
     * ---
     *
     * [--private-key-file=<file>]
     * : File with the private key (for --type=pq or --type=x25519).
     */
    public function key_shares(array $args, array $assoc_args): void
    {
        $type = (string) ($assoc_args['type'] ?? 'master');
        $ring = $this->ring();
        try {
            if ($type === 'master') {
                $secret = $ring->master();
                if ($secret === null) WP_CLI::error('No BAKKUAPPU_MASTER_KEY is configured.');
                $code = 'M';
            } else {
                $this->loadPrivateKey($ring, $assoc_args, true);
                $secret = (string) $ring->privateSecret();
                $code = $type === 'pq' ? 'P' : 'S';
                if ($code === 'P' && !PQ::available()) WP_CLI::error('Post-quantum code is not available: ' . PQ::reason());
            }
            foreach (Shares::create($code, $secret) as $x => $text) {
                WP_CLI::line($x . ': ' . $text);
            }
        } catch (Throwable $e) {
            WP_CLI::error($e->getMessage());
        }
        WP_CLI::warning('Any two of these shares restore the key. Keep them in different places (e.g. drawer, safe, trusted person).');
    }

    /**
     * Restores a key from two recovery shares and prints it.
     *
     * The shares are read from the prompt (not as arguments, which are visible in the process
     * list) or from a file with one share per line.
     *
     * ## OPTIONS
     *
     * [--file=<file>]
     * : File with two shares, one per line.
     */
    public function key_restore(array $args, array $assoc_args): void
    {
        $lines = [];
        $file = (string) ($assoc_args['file'] ?? '');
        if ($file !== '') {
            $lines = preg_split('/\R/', trim((string) @file_get_contents($file))) ?: [];
        } else {
            foreach ([1, 2] as $n) {
                WP_CLI::out('Share ' . $n . ': ');
                $lines[] = trim((string) fgets(STDIN));
            }
        }
        $lines = array_values(array_filter(array_map('trim', $lines)));
        if (count($lines) < 2) WP_CLI::error('Two shares are needed.');
        try {
            $r = Shares::restore($lines[0], $lines[1]);
        } catch (Throwable $e) {
            WP_CLI::error($e->getMessage());
        }
        WP_CLI::success('Key restored (' . Shares::TYPES[$r['type']] . '):');
        if ($r['type'] === 'M') {
            WP_CLI::log('  \'BAKKUAPPU_MASTER_KEY\' => \'' . sodium_bin2hex($r['secret']) . '\',');
        } else {
            WP_CLI::log('  ' . sodium_bin2hex($r['secret']));
            WP_CLI::log('This is a private key: use it for a restore, do not store it on the server.');
        }
    }

    /**
     * Checks that the post-quantum code (X-Wing) works with this PHP.
     */
    public function pq_selftest(): void
    {
        $fail = 0;
        foreach (PQ::selftest() as $row) {
            if (!$row['ok']) $fail++;
            WP_CLI::log(sprintf('%s %s%s', $row['ok'] ? '[OK]  ' : '[FAIL]', $row['label'], $row['info'] !== '' ? '  (' . $row['info'] . ')' : ''));
        }
        if ($fail) WP_CLI::error($fail . ' check(s) failed.');
        WP_CLI::success('Post-quantum self test passed.');
    }

    /**
     * Shows which keys are configured.
     */
    public function keys(): void
    {
        $ring = $this->ring();
        // Where Bakkuappu looks for keys and what it found
        foreach (KeyRing::diagnose() as $d) {
            WP_CLI::log(($d['ok'] ? '[OK]   ' : '[FAIL] ') . $d['text']);
        }
        foreach ($ring->problems() as $problem) {
            WP_CLI::log('[FAIL] ' . $problem);
        }
        WP_CLI::log('');
        $src = fn(string $n) => $ring->source($n) === 'file' ? 'secrets file' : ($ring->source($n) === 'wp-config' ? 'wp-config.php' : '-');
        $rows = [];
        if ($ring->master()) $rows[] = ['key' => 'BAKKUAPPU_MASTER_KEY', 'key_id' => KeyRing::id($ring->master()), 'source' => $src('BAKKUAPPU_MASTER_KEY')];
        foreach ($ring->oldKeys() as $k) $rows[] = ['key' => 'BAKKUAPPU_OLD_KEYS', 'key_id' => KeyRing::id($k), 'source' => $src('BAKKUAPPU_OLD_KEYS')];
        if ($ring->publicKey()) $rows[] = ['key' => 'BAKKUAPPU_PUBLIC_KEY', 'key_id' => KeyRing::id($ring->publicKey(), true), 'source' => $src('BAKKUAPPU_PUBLIC_KEY')];
        if ($ring->pqPublicKey()) $rows[] = ['key' => 'BAKKUAPPU_PQ_PUBLIC_KEY', 'key_id' => KeyRing::pqId($ring->pqPublicKey()), 'source' => $src('BAKKUAPPU_PQ_PUBLIC_KEY')];
        \WP_CLI\Utils\format_items('table', $rows, ['key', 'key_id', 'source']);
        WP_CLI::log('New backups: ' . match ($ring->mode()) {
            'pq' => 'post-quantum public key, X-Wing (readable only with the post-quantum private key)',
            'sealed' => 'public key, X25519 (readable only with the private key)',
            default => 'master key',
        });
        WP_CLI::log('Post-quantum: ' . (PQ::available() ? 'available' : 'not available - ' . PQ::reason()));
        $secrets = KeyRing::secretsFile();
        WP_CLI::log('Secrets file: ' . ($secrets === '' ? 'not set (BAKKUAPPU_SECRETS_FILE in wp-config.php)' : $secrets . (is_file($secrets) ? ' (found)' : ' (not found)')));
    }

    /**
     * Checks the offsite targets (BAKKUAPPU_S3 / BAKKUAPPU_SFTP): configuration, login,
     * listing and writing a small test file.
     */
    public function remote_test(): void
    {
        foreach (RemoteConfig::problems() as $problem) {
            WP_CLI::warning($problem);
        }
        $targets = RemoteConfig::targets();
        if ($targets === []) WP_CLI::error('No usable offsite target is configured (BAKKUAPPU_S3 or BAKKUAPPU_SFTP in the secrets file).');
        $fail = 0;
        foreach ($targets as $t) {
            try {
                $count = count($t->listFiles());
                $t->putText('bakkuappu-connection-test.json', (string) wp_json_encode(['site' => home_url('/'), 'time' => time()]));
                WP_CLI::log('[OK]   ' . $t->label() . ' - listing and writing work (' . $count . ' files there).');
            } catch (Throwable $e) {
                $fail++;
                WP_CLI::log('[FAIL] ' . $t->label() . ' - ' . $e->getMessage());
            }
        }
        if ($fail) WP_CLI::error($fail . ' target(s) not working.');
        WP_CLI::success('Offsite targets work. Bakkuappu never deletes anything there: set up retention on the target itself (e.g. lifecycle rules).');
    }

    /**
     * Lists the backups on an offsite target.
     *
     * ## OPTIONS
     *
     * [--target=<target>]
     * : s3 or sftp (default: the first configured target).
     *
     * [--format=<format>]
     * : table, csv, json, yaml
     * ---
     * default: table
     * ---
     */
    public function remote_list(array $args, array $assoc_args): void
    {
        $t = $this->target($assoc_args);
        $rows = [];
        foreach (RemoteSync::remoteBackups($t) as $b) {
            $m = $b['meta'];
            $c = $m['chain'] ?? null;
            $rows[] = [
                'name'  => $b['name'],
                'type'  => (string) ($m['kind'] ?? (str_starts_with($b['name'], 'db_') ? 'db' : 'files')),
                'date'  => isset($m['created']) ? wp_date('Y-m-d H:i:s', (int) $m['created']) : '',
                'size'  => size_format($b['size']),
                'chain' => is_array($c) ? $c['id'] . ' ' . ((int) $c['seq'] === 0 ? 'full' : '#' . (int) $c['seq']) : '',
                'site'  => (string) ($m['site'] ?? ''),
                'local' => is_file($this->vault() . DIRECTORY_SEPARATOR . $b['name']) ? 'yes' : '',
            ];
        }
        \WP_CLI\Utils\format_items($assoc_args['format'] ?? 'table', $rows, ['name', 'type', 'date', 'size', 'chain', 'site', 'local']);
    }

    /**
     * Uploads every backup that is not on the offsite targets yet (also when the automatic
     * upload is switched off in the settings).
     */
    public function remote_upload(array $args, array $assoc_args): void
    {
        $this->job('backup', 'offsite upload', $assoc_args, function (BackupService $s) {
            $s->uploadOffsite(true);
            return 'Offsite copies are up to date.';
        });
    }

    /**
     * Downloads a backup from an offsite target into the vault - for an increment the whole
     * chain up to it. Then restore it with "wp bakkuappu restore --file=<file>".
     *
     * ## OPTIONS
     *
     * --file=<file>
     * : Name from "wp bakkuappu remote_list".
     *
     * [--target=<target>]
     * : s3 or sftp (default: the first configured target).
     */
    public function remote_fetch(array $args, array $assoc_args): void
    {
        $t = $this->target($assoc_args);
        $name = basename((string) ($assoc_args['file'] ?? ''));
        $this->job('backup', 'offsite download ' . $name, $assoc_args, function (BackupService $s, string $vault) use ($t, $name) {
            $got = (new RemoteSync($vault))->fetch($t, $name, fn (string $l) => WP_CLI::log($l));
            return 'In the vault: ' . implode(', ', $got) . '. Restore with: wp bakkuappu restore --file=' . $name;
        });
    }

    private function target(array $assoc): \Bakkuappu\Remote\Target
    {
        foreach (RemoteConfig::problems() as $problem) {
            WP_CLI::warning($problem);
        }
        $want = (string) ($assoc['target'] ?? '');
        $targets = RemoteConfig::targets();
        foreach ($targets as $t) {
            if ($want === '' || $t->id() === $want) return $t;
        }
        WP_CLI::error($want === '' ? 'No usable offsite target is configured.' : 'Target "' . $want . '" is not configured.');
    }
}
