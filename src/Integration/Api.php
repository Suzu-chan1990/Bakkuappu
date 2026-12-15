<?php
declare(strict_types=1);

namespace Bakkuappu\Integration;

use Bakkuappu\Crypt\KeyRing;
use Bakkuappu\Storage\BackupFile;
use Bakkuappu\Storage\VaultManager;
use Bakkuappu\Support\Background;
use Bakkuappu\Support\JobLog;
use Bakkuappu\Support\Settings;

/**
 * Stable interface for other plugins (e.g. Tegatai Secure).
 *
 * Other plugins only use what is listed here, never the internal classes, so Bakkuappu can
 * change its internals without breaking them. Check for the class and VERSION first:
 *
 *   if (class_exists('Bakkuappu\Integration\Api') && \Bakkuappu\Integration\Api::VERSION >= 1) { ... }
 *
 * - status(): read-only state, no secrets and no paths
 * - requestBackup(): starts a database (or incremental files) backup in the background
 * - action "bakkuappu_request_backup" ($type, $reason, $source): the same as a hook
 * - action "bakkuappu_job_finished" ($job): fired when a backup, restore or verification
 *   job ends (also in the WP-CLI process that runs the job)
 *
 * Restores are deliberately not part of this interface: they stay in Bakkuappu's own admin
 * page and WP-CLI commands, with their own confirmation.
 */
final class Api
{
    public const int VERSION = 1;

    /** Types another plugin may request: no full files backup (can be very large). */
    public const array REQUESTABLE = ['db', 'incremental'];

    /** Minimum gap between two requested backups (any source). */
    private const int REQUEST_GAP = 10 * MINUTE_IN_SECONDS;

    public static function init(): void
    {
        add_action('bakkuappu_request_backup', static function ($type = 'db', $reason = '', $source = ''): void {
            self::requestBackup((string) $type, (string) $reason, (string) $source);
        }, 10, 3);
    }

    /**
     * Current state.
     *
     * @return array{api:int,version:string,configured:bool,can_backup:bool,mode:string,schedule:string,schedule_type:string,inc_schedule:string,last_db:int,last_files:int,count:int,size:int,running:bool,job:array{status:string,kind:string,detail:string,trigger:string,time:int},admin_url:string}
     */
    public static function status(): array
    {
        $s = Settings::get();
        $out = [
            'api'           => self::VERSION,
            'version'       => (string) BAKKUAPPU_VERSION,
            'configured'    => false,
            'can_backup'    => false,
            'mode'          => 'none',
            'schedule'      => (string) $s['schedule'],
            'schedule_type' => (string) $s['schedule_type'],
            'inc_schedule'  => (string) $s['inc_schedule'],
            'last_db'       => 0,
            'last_files'    => 0,
            'count'         => 0,
            'size'          => 0,
            'running'       => false,
            'job'           => ['status' => '', 'kind' => '', 'detail' => '', 'trigger' => '', 'time' => 0],
            'admin_url'     => admin_url('admin.php?page=bakkuappu'),
        ];
        try {
            $ring = KeyRing::get();
            $out['can_backup'] = $ring->canBackup();
            $out['mode'] = $out['can_backup'] ? (string) $ring->mode() : 'none';

            $vault = (new VaultManager())->getVaultPath();
            if ($vault === '' || !is_dir($vault)) return $out;
            $out['configured'] = true;

            foreach (glob($vault . DIRECTORY_SEPARATOR . '*.enc') ?: [] as $path) {
                $info = BackupFile::parse(basename($path));
                if ($info === null) continue;
                $out['count']++;
                $out['size'] += (int) @filesize($path);
                // Safety copies before a restore and uploaded files are no regular backups
                if (in_array($info['label'], ['prerestore', 'upload'], true)) continue;
                $key = 'last_' . $info['kind'];
                if ($info['time'] > $out[$key]) $out[$key] = (int) $info['time'];
            }

            $out['running'] = JobLog::isRunning($vault);
            $job = JobLog::latest($vault);
            if (is_array($job)) {
                $out['job'] = [
                    'status'  => (string) ($job['status'] ?? ''),
                    'kind'    => (string) ($job['kind'] ?? ''),
                    'detail'  => (string) ($job['detail'] ?? ''),
                    'trigger' => (string) ($job['trigger'] ?? ''),
                    'time'    => (int) (!empty($job['finished']) ? $job['finished'] : ($job['started'] ?? 0)),
                ];
            }
        } catch (\Throwable $e) {
            // A broken setup must never break the caller
        }
        return $out;
    }

    /**
     * Starts a backup in the background (WP-CLI), like the "Back up now" button.
     *
     * @param string $type   db | incremental (incremental needs a files chain; the first run is a full files backup)
     * @param string $reason Short text for the job log, e.g. "File quarantined"
     * @param string $source Name of the calling plugin, e.g. "Tegatai Secure"
     * @return array{0:bool,1:string} [started, message]
     */
    public static function requestBackup(string $type, string $reason = '', string $source = ''): array
    {
        if (!in_array($type, self::REQUESTABLE, true)) {
            return [false, 'Only these backup types can be requested: ' . implode(', ', self::REQUESTABLE) . '.'];
        }
        try {
            if (!KeyRing::get()->canBackup()) return [false, 'Bakkuappu has no key for backups.'];
            $vault = (new VaultManager())->ensureVaultExists();
            if (JobLog::isRunning($vault)) return [false, 'A Bakkuappu job is already running.'];
        } catch (\Throwable $e) {
            return [false, $e->getMessage()];
        }
        if (get_transient('bakkuappu_api_last_request')) {
            return [false, 'A backup was requested less than 10 minutes ago.'];
        }

        $reason = self::plain($reason, 120);
        $source = self::plain($source, 60);
        $args = ['run', '--type=' . $type, '--trigger=integration'];
        if ($reason !== '' || $source !== '') {
            $args[] = '--reason=' . ($source !== '' ? $source . ': ' : '') . $reason;
        }
        [$ok, $message] = Background::start($args);
        if ($ok) set_transient('bakkuappu_api_last_request', time(), self::REQUEST_GAP);
        return [$ok, $message];
    }

    /**
     * Fires "bakkuappu_job_finished" with the public part of a job (no log lines).
     */
    public static function jobFinished(array $job): void
    {
        do_action('bakkuappu_job_finished', [
            'kind'     => (string) ($job['kind'] ?? ''),
            'detail'   => (string) ($job['detail'] ?? ''),
            'trigger'  => (string) ($job['trigger'] ?? ''),
            'status'   => (string) ($job['status'] ?? ''),
            'started'  => (int) ($job['started'] ?? 0),
            'finished' => (int) ($job['finished'] ?? 0),
            'summary'  => (string) ($job['summary'] ?? ''),
            'files'    => array_values(array_map('strval', (array) ($job['files'] ?? []))),
        ]);
    }

    // One line of plain text without control characters.
    private static function plain(string $s, int $max): string
    {
        $s = trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', wp_strip_all_tags($s)));
        return function_exists('mb_substr') ? mb_substr($s, 0, $max) : substr($s, 0, $max);
    }
}
