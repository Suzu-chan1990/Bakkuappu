<?php
declare(strict_types=1);

namespace Bakkuappu\Remote;

use Bakkuappu\Crypt\KeyRing;

/**
 * Offsite targets from the secrets file (or constants in wp-config.php) - never from the
 * database, like the keys:
 *
 *   'BAKKUAPPU_S3' => [
 *       'endpoint'   => 'https://s3.eu-central-003.backblazeb2.com',
 *       'region'     => 'eu-central-003',
 *       'bucket'     => 'my-backups',
 *       'prefix'     => 'vtubes.tokyo/',          // optional
 *       'key'        => 'access key id',
 *       'secret'     => 'secret access key',
 *       'path_style' => false,                    // true for MinIO and similar
 *   ],
 *   'BAKKUAPPU_SFTP' => [
 *       'host'        => 'u123456.your-storagebox.de',
 *       'port'        => 23,
 *       'user'        => 'u123456',
 *       'path'        => 'backups/vtubes.tokyo',  // relative to the login folder or absolute
 *       'key_file'    => '/path/outside/webroot/id_ed25519',
 *       'known_hosts' => '/path/outside/webroot/known_hosts',
 *       'method'      => 'rsync',                 // rsync (default) or sftp
 *   ],
 */
final class RemoteConfig
{
    /** @var list<string> */
    private static array $problems = [];

    /**
     * Configured targets; invalid configurations are reported by problems().
     *
     * @return list<Target>
     */
    public static function targets(): array
    {
        self::$problems = [];
        $out = [];
        $s3 = self::value('BAKKUAPPU_S3');
        if ($s3 !== null) {
            try {
                $out[] = new S3Target(is_array($s3) ? $s3 : []);
            } catch (\Throwable $e) {
                self::$problems[] = 'BAKKUAPPU_S3: ' . $e->getMessage();
            }
        }
        $sftp = self::value('BAKKUAPPU_SFTP');
        if ($sftp !== null) {
            try {
                $out[] = new SftpTarget(is_array($sftp) ? $sftp : []);
            } catch (\Throwable $e) {
                self::$problems[] = 'BAKKUAPPU_SFTP: ' . $e->getMessage();
            }
        }
        return $out;
    }

    /** @return list<string> */
    public static function problems(): array
    {
        self::targets();
        return self::$problems;
    }

    public static function byId(string $id): ?Target
    {
        foreach (self::targets() as $t) {
            if ($t->id() === $id) return $t;
        }
        return null;
    }

    private static function value(string $name): mixed
    {
        if (defined($name)) return constant($name);
        $file = KeyRing::readSecretsFile();
        return $file[$name] ?? null;
    }
}
