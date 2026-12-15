<?php
declare(strict_types=1);

namespace Bakkuappu\Crypt;

use RuntimeException;

/**
 * All keys Bakkuappu knows about.
 *
 * Sources (a constant in wp-config.php wins over the secrets file):
 *   BAKKUAPPU_MASTER_KEY  current symmetric key (64 hex)
 *   BAKKUAPPU_OLD_KEYS    previous symmetric keys, only used to read older backups
 *   BAKKUAPPU_PUBLIC_KEY  X25519 public key (64 hex). When set, new backups are encrypted so
 *                         that only the matching private key can open them; the private key
 *                         is never stored on the server and is given only for a restore.
 *   BAKKUAPPU_PQ_PUBLIC_KEY  X-Wing public key (base64, 1216 bytes), post-quantum. Takes
 *                         precedence over BAKKUAPPU_PUBLIC_KEY; the private key (a 32-byte seed,
 *                         64 hex) stays off the server in the same way.
 *
 * Secrets file: the path in BAKKUAPPU_SECRETS_FILE (wp-config.php). There is no default
 * location: whether a folder lies outside the web root depends on the server, so the
 * administrator sets the path. The file returns an array with the names above.
 */
final class KeyRing
{
    public const array NAMES = ['BAKKUAPPU_MASTER_KEY', 'BAKKUAPPU_OLD_KEYS', 'BAKKUAPPU_PUBLIC_KEY', 'BAKKUAPPU_PQ_PUBLIC_KEY'];

    private ?string $master = null;
    /** @var list<string> */
    private array $old = [];
    private ?string $public = null;
    private ?string $pqPublic = null;
    private ?string $privateKeypair = null;
    private ?string $privateSecret = null;
    /** @var array<string,string> name => 'wp-config' | 'file' */
    private array $sources = [];
    /** @var list<string> */
    private array $problems = [];

    private static ?KeyRing $instance = null;

    public static function get(): self
    {
        return self::$instance ??= self::load();
    }

    /**
     * Path of the secrets file, or '' when BAKKUAPPU_SECRETS_FILE is not set.
     */
    public static function secretsFile(): string
    {
        if (defined('BAKKUAPPU_SECRETS_FILE') && is_string(BAKKUAPPU_SECRETS_FILE)) {
            return trim(BAKKUAPPU_SECRETS_FILE);
        }
        return '';
    }

    /**
     * @return array<string,mixed>
     */
    public static function readSecretsFile(): array
    {
        $file = self::secretsFile();
        if ($file === '' || !@is_file($file) || !@is_readable($file)) return [];
        $data = self::includeFile($file);
        return is_array($data) ? $data : [];
    }

    /** Last error while reading the secrets file ('' when there was none). */
    private static string $readError = '';

    /**
     * Includes the secrets file; a syntax error in it must not break the page, it is reported
     * by diagnose() instead.
     */
    private static function includeFile(string $file): mixed
    {
        self::$readError = '';
        try {
            return include $file;
        } catch (\ParseError $e) {
            self::$readError = 'Syntax error in the secrets file, line ' . $e->getLine() . ': ' . $e->getMessage() . ' (check quotes, commas and brackets).';
        } catch (\Throwable $e) {
            self::$readError = 'The secrets file could not be loaded: ' . $e->getMessage();
        }
        return null;
    }

    /**
     * Why keys are (not) found: one line per finding, for the admin and WP-CLI.
     *
     * @return list<array{ok:bool,text:string}>
     */
    public static function diagnose(): array
    {
        $out = [];
        $add = static function (bool $ok, string $text) use (&$out): void {
            $out[] = ['ok' => $ok, 'text' => $text];
        };
        $file = self::secretsFile();
        $constants = array_values(array_filter(self::NAMES, 'defined'));
        if ($constants !== []) {
            $add(true, 'Constants in wp-config.php: ' . implode(', ', $constants));
        }
        if (!defined('BAKKUAPPU_SECRETS_FILE')) {
            $add($constants !== [], 'BAKKUAPPU_SECRETS_FILE is not defined in wp-config.php, so no secrets file is read. Since 2.0.4 there is no default location.');
            // Hint for installations from 2.0.3 or older, which used this location without a setting
            $legacy = dirname(rtrim(ABSPATH, '/\\')) . '/secrets/bakkuappu-secrets.php';
            if (@is_file($legacy)) {
                $add(false, 'A secrets file exists at the location used up to 2.0.3: ' . $legacy . ' - add define(\'BAKKUAPPU_SECRETS_FILE\', \'' . $legacy . '\'); to wp-config.php.');
            }
            return $out;
        }
        if (!is_string(BAKKUAPPU_SECRETS_FILE) || $file === '') {
            $add(false, 'BAKKUAPPU_SECRETS_FILE is empty or not a text.');
            return $out;
        }
        if (!str_starts_with($file, '/') && !preg_match('#^[A-Za-z]:[\\\\/]#', $file)) {
            $add(false, 'BAKKUAPPU_SECRETS_FILE is not an absolute path: ' . $file);
        }
        $basedir = (string) ini_get('open_basedir');
        if ($basedir !== '') {
            $inside = false;
            foreach (explode(PATH_SEPARATOR, $basedir) as $dir) {
                $dir = rtrim($dir, '/\\');
                if ($dir !== '' && str_starts_with($file, $dir . '/')) { $inside = true; break; }
            }
            if (!$inside) $add(false, 'The secrets file is outside the PHP open_basedir of this site (' . $basedir . '), so PHP may not read it.');
        }
        if (!@is_file($file)) {
            $add(false, 'Secrets file not found: ' . $file . ' (check the path, and that the PHP user may enter every folder on the way).');
            return $out;
        }
        if (!@is_readable($file)) {
            $user = function_exists('posix_geteuid') && function_exists('posix_getpwuid') ? (string) (posix_getpwuid(posix_geteuid())['name'] ?? '') : '';
            $add(false, 'Secrets file found but not readable for the PHP user' . ($user !== '' ? ' (' . $user . ')' : '') . ': ' . $file);
            return $out;
        }
        $data = self::includeFile($file);
        if (self::$readError !== '') {
            $add(false, self::$readError);
            return $out;
        }
        if (!is_array($data)) {
            $add(false, 'The secrets file does not return an array. It must look like: <?php return [ \'BAKKUAPPU_MASTER_KEY\' => \'...\' ];');
            return $out;
        }
        $known = array_values(array_intersect(array_keys($data), self::NAMES));
        $unknown = array_values(array_diff(array_keys($data), self::NAMES, ['BAKKUAPPU_PRIVATE_KEY', 'BAKKUAPPU_PQ_PRIVATE_KEY', 'BAKKUAPPU_S3', 'BAKKUAPPU_SFTP']));
        $add($known !== [], 'Secrets file read: ' . $file . ($known !== [] ? ' - keys: ' . implode(', ', $known) : ' - it contains none of the Bakkuappu key names.'));
        if ($unknown !== []) {
            $add(false, 'Unknown names in the secrets file (typo?): ' . implode(', ', array_map('strval', $unknown)));
        }
        return $out;
    }

    public static function load(): self
    {
        $ring = new self();
        $file = self::readSecretsFile();
        $value = static function (string $name) use ($file, $ring) {
            if (defined($name)) {
                $ring->sources[$name] = 'wp-config';
                $v = constant($name);
            } elseif (array_key_exists($name, $file)) {
                $ring->sources[$name] = 'file';
                $v = $file[$name];
            } else {
                return null;
            }
            // Copied keys often carry spaces or line breaks: they are never part of a key
            if (is_string($v)) return (string) preg_replace('/\s+/', '', $v);
            if (is_array($v)) return array_map(static fn ($x) => is_string($x) ? (string) preg_replace('/\s+/', '', $x) : $x, $v);
            return $v;
        };

        $master = $value('BAKKUAPPU_MASTER_KEY');
        if (is_string($master) && $master !== '') {
            if (self::isHexKey($master)) $ring->master = sodium_hex2bin($master);
            else $ring->problems[] = 'BAKKUAPPU_MASTER_KEY is not a 64-character hex key.';
        }

        $old = $value('BAKKUAPPU_OLD_KEYS');
        if (is_string($old)) $old = preg_split('/[,;]+/', $old, -1, PREG_SPLIT_NO_EMPTY);
        foreach ((array) $old as $k) {
            if (is_string($k) && self::isHexKey($k)) $ring->old[] = sodium_hex2bin($k);
            elseif ($k !== '' && $k !== null) $ring->problems[] = 'An entry in BAKKUAPPU_OLD_KEYS is not a 64-character hex key.';
        }

        $public = $value('BAKKUAPPU_PUBLIC_KEY');
        if (is_string($public) && $public !== '') {
            if (self::isHexKey($public)) $ring->public = sodium_hex2bin($public);
            else $ring->problems[] = 'BAKKUAPPU_PUBLIC_KEY is not a 64-character hex key.';
        }

        $pq = $value('BAKKUAPPU_PQ_PUBLIC_KEY');
        if (is_string($pq) && trim($pq) !== '') {
            $raw = base64_decode(trim($pq), true);
            if (is_string($raw) && strlen($raw) === PQ::PUBLIC_BYTES) {
                $ring->pqPublic = $raw;
                if (!PQ::available()) {
                    $ring->problems[] = 'BAKKUAPPU_PQ_PUBLIC_KEY is set, but post-quantum encryption cannot run on this server: ' . PQ::reason() . ' Backups fail until this is fixed.';
                }
            } else {
                $ring->problems[] = 'BAKKUAPPU_PQ_PUBLIC_KEY is not a valid post-quantum public key (base64, 1216 bytes).';
            }
        }

        // The private key must never live on the server
        if (defined('BAKKUAPPU_PRIVATE_KEY') || array_key_exists('BAKKUAPPU_PRIVATE_KEY', $file) || array_key_exists('BAKKUAPPU_PQ_PRIVATE_KEY', $file) || defined('BAKKUAPPU_PQ_PRIVATE_KEY')) {
            $ring->problems[] = 'A private key (BAKKUAPPU_PRIVATE_KEY) is stored on the server and is ignored. It does not belong on the server - remove it.';
        }
        return $ring;
    }

    public static function isHexKey(string $hex): bool
    {
        return strlen($hex) === 64 && ctype_xdigit($hex);
    }

    /**
     * Short, non-secret key identifier (16 hex). For symmetric keys a keyed hash is used,
     * so the identifier reveals nothing about the key.
     */
    public static function id(string $binaryKey, bool $public = false): string
    {
        $context = $public ? 'bakkuappu-public-key-id' : 'bakkuappu-key-id-v2';
        // generichash needs at least 16 bytes of output; 8 are enough for an identifier
        return sodium_bin2hex(substr(sodium_crypto_generichash($context, $binaryKey, 16), 0, 8));
    }

    /**
     * Key identifier of a post-quantum public key (16 hex). The public key is longer than a
     * generichash key may be, so it is hashed as the message with its own context.
     */
    public static function pqId(string $publicKey): string
    {
        return sodium_bin2hex(substr(sodium_crypto_generichash('bakkuappu-pq-key-id' . $publicKey, '', 16), 0, 8));
    }

    public function master(): ?string { return $this->master; }
    public function publicKey(): ?string { return $this->public; }
    public function pqPublicKey(): ?string { return $this->pqPublic; }
    /** @return list<string> */
    public function oldKeys(): array { return $this->old; }
    /** @return list<string> */
    public function problems(): array { return $this->problems; }
    public function source(string $name): ?string { return $this->sources[$name] ?? null; }

    /** New backups: post-quantum key first, then the X25519 public key, then the master key. */
    public function mode(): string
    {
        if ($this->pqPublic !== null) return 'pq';
        return $this->public !== null ? 'sealed' : 'symmetric';
    }

    public function canBackup(): bool
    {
        return $this->pqPublic !== null || $this->public !== null || $this->master !== null;
    }

    /** Key ID of the key new backups are made with ('' without key). */
    public function currentId(): string
    {
        return match ($this->mode()) {
            'pq' => self::pqId((string) $this->pqPublic),
            'sealed' => self::id((string) $this->public, true),
            default => $this->master !== null ? self::id($this->master) : '',
        };
    }

    /**
     * Symmetric keys for reading: current first, then the old ones.
     *
     * @return list<string>
     */
    public function symmetricKeys(): array
    {
        return array_values(array_filter(array_merge([$this->master], $this->old)));
    }

    public function symmetricById(string $id): ?string
    {
        foreach ($this->symmetricKeys() as $k) {
            if (hash_equals(self::id($k), $id)) return $k;
        }
        return null;
    }

    /**
     * Private key given for one restore/verify (never stored): 64 hex characters, either an
     * X25519 private key or a post-quantum private key (seed). Which one is meant follows from
     * the backup being opened.
     */
    public function setPrivateKey(#[\SensitiveParameter] string $hex): void
    {
        $hex = trim($hex);
        if (!self::isHexKey($hex)) {
            throw new RuntimeException('The private key must have 64 hex characters.');
        }
        $secret = sodium_hex2bin($hex);
        $public = sodium_crypto_box_publickey_from_secretkey($secret);
        $this->privateKeypair = sodium_crypto_box_keypair_from_secretkey_and_publickey($secret, $public);
        $this->privateSecret = $secret;
    }

    public function privateKeypair(): ?string
    {
        return $this->privateKeypair;
    }

    /** The given private key as 32 raw bytes (post-quantum seed), or null. */
    public function privateSecret(): ?string
    {
        return $this->privateSecret;
    }

    /**
     * New post-quantum key pair: [private key hex (seed), public key base64].
     *
     * @return array{0:string,1:string}
     */
    public static function generatePqKeypair(): array
    {
        $seed = random_bytes(PQ::SEED_BYTES);
        $public = PQ::publicKey($seed);
        return [sodium_bin2hex($seed), base64_encode($public)];
    }

    /**
     * New key pair: [secret hex, public hex].
     *
     * @return array{0:string,1:string}
     */
    public static function generateKeypair(): array
    {
        $kp = sodium_crypto_box_keypair();
        return [sodium_bin2hex(sodium_crypto_box_secretkey($kp)), sodium_bin2hex(sodium_crypto_box_publickey($kp))];
    }
}
