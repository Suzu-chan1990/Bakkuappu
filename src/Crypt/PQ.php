<?php
declare(strict_types=1);

namespace Bakkuappu\Crypt;

use RuntimeException;

/**
 * Post-quantum key encapsulation: X-Wing (X25519 + ML-KEM-768).
 *
 * Wraps the bundled library paragonie/pqcrypto_compat (lib/pqcrypto-compat, ISC license), the
 * same copy and the same construction as Tegatai Secure 2.3. The private key is a 32-byte
 * seed; the public key (1216 bytes) is derived from it.
 *
 * The library is pure PHP and has not been independently audited. X-Wing is hybrid: it
 * contains X25519, so the classical protection stays in place even if the post-quantum part
 * had a flaw. The library is only loaded when it is used; if another plugin already provides
 * the ParagonIE\PQCrypto namespace, that copy is used.
 */
final class PQ
{
    public const int SEED_BYTES = 32;
    public const int PUBLIC_BYTES = 1216;
    public const int CT_BYTES = 1120;

    private static ?bool $loaded = null;
    private static string $reason = '';
    private static string $source = '';

    /** True when PHP and the library can run X-Wing on this server. */
    public static function available(): bool
    {
        if (self::$loaded !== null) return self::$loaded;
        self::$loaded = false;
        if (PHP_INT_SIZE !== 8) {
            self::$reason = '64-bit PHP is required.';
            return false;
        }
        if (!function_exists('sodium_crypto_scalarmult') || !function_exists('sodium_crypto_scalarmult_base')) {
            self::$reason = 'The PHP sodium extension is missing.';
            return false;
        }
        if (class_exists('ParagonIE\\PQCrypto\\Compat', false)) {
            self::$source = 'loaded by another plugin';
        } else {
            self::$source = 'lib/pqcrypto-compat';
            $base = dirname(__DIR__, 2) . '/lib/pqcrypto-compat/src/';
            if (!is_readable($base . 'Compat.php')) {
                self::$reason = 'The bundled library lib/pqcrypto-compat is missing.';
                return false;
            }
            spl_autoload_register(static function (string $class) use ($base): void {
                $prefix = 'ParagonIE\\PQCrypto\\';
                if (strncmp($class, $prefix, strlen($prefix)) !== 0) return;
                $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
                // Class names only consist of letters, digits and namespace separators
                if (!preg_match('#^[A-Za-z0-9_/]+$#', $rel)) return;
                $file = $base . $rel . '.php';
                if (is_readable($file)) require_once $file;
            });
        }
        self::$loaded = class_exists('ParagonIE\\PQCrypto\\Compat');
        if (!self::$loaded) self::$reason = 'The post-quantum library could not be loaded.';
        return self::$loaded;
    }

    /** Why available() is false ('' when it is true). */
    public static function reason(): string
    {
        self::available();
        return self::$reason;
    }

    private static function need(): void
    {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- fixed text, escaped where it is shown
        if (!self::available()) throw new RuntimeException(self::$reason);
    }

    /** Public key (1216 bytes) from a 32-byte seed. */
    public static function publicKey(#[\SensitiveParameter] string $seed): string
    {
        self::need();
        if (strlen($seed) !== self::SEED_BYTES) throw new RuntimeException('A post-quantum private key must be 32 bytes.');
        return \ParagonIE\PQCrypto\Compat::xwing_seed_keypair($seed)[1]->bytes();
    }

    /**
     * Fresh shared key for the holder of $publicKey.
     *
     * @return array{key:string,ct:string} 32-byte shared key and the 1120-byte ciphertext
     */
    public static function encaps(string $publicKey): array
    {
        self::need();
        if (strlen($publicKey) !== self::PUBLIC_BYTES) throw new RuntimeException('Invalid post-quantum public key.');
        $r = \ParagonIE\PQCrypto\Compat::xwing_encaps($publicKey);
        return ['key' => $r['sharedKey'], 'ct' => $r['ciphertext']];
    }

    /**
     * Shared key from a ciphertext. A damaged ciphertext or a wrong seed gives a different
     * (random-looking) key, never an error ("implicit rejection"); the authenticated
     * decryption that uses the key fails then.
     */
    public static function decaps(#[\SensitiveParameter] string $seed, string $ct): string
    {
        self::need();
        if (strlen($seed) !== self::SEED_BYTES) throw new RuntimeException('A post-quantum private key must be 32 bytes.');
        if (strlen($ct) !== self::CT_BYTES) throw new RuntimeException('Invalid post-quantum ciphertext.');
        return \ParagonIE\PQCrypto\Compat::xwing_decaps($seed, $ct);
    }

    /**
     * Stream key of a backup from the X-Wing shared key (HKDF-SHA256, own label, bound to the
     * KEM ciphertext).
     */
    public static function streamKey(#[\SensitiveParameter] string $shared, string $ct): string
    {
        $key = hash_hkdf('sha256', $shared, SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES, 'bakkuappu-backup-xwing-v1', hash('sha256', $ct, true));
        sodium_memzero($shared);
        return $key;
    }

    /**
     * Known-answer test and round trips.
     *
     * @return list<array{label:string,ok:bool,info:string}>
     */
    public static function selftest(): array
    {
        $rows = [];
        $add = static function (string $label, bool $ok, string $info = '') use (&$rows): void {
            $rows[] = ['label' => $label, 'ok' => $ok, 'info' => $info];
        };
        $add('64-bit PHP ' . PHP_VERSION, PHP_INT_SIZE === 8);
        $add('sodium', function_exists('sodium_crypto_scalarmult'));
        if (!self::available()) {
            $add('library', false, self::$reason);
            return $rows;
        }
        $add('library', true, self::$source);
        try {
            // Same known answer as Tegatai Secure (cross-checked against an independent implementation)
            $add('KAT X-Wing', hash('sha256', self::publicKey(hash('sha256', 'tegatai-xwing', true))) === '63f6dbc4b16dbb2e68bbf84951a3e8a66a9ea9f034b22264257f568720c461b0');
            $seed = random_bytes(self::SEED_BYTES);
            $t = microtime(true);
            $pk = self::publicKey($seed);
            $e = self::encaps($pk);
            $k = self::decaps($seed, $e['ct']);
            $add('X-Wing round trip', hash_equals($e['key'], $k), number_format((microtime(true) - $t) * 1000, 1) . ' ms');
            $bad = $e['ct'];
            $bad[10] = chr(ord($bad[10]) ^ 1);
            $add('X-Wing tampered ciphertext', !hash_equals($e['key'], self::decaps($seed, $bad)));
            $add('X-Wing wrong private key', !hash_equals($e['key'], self::decaps(random_bytes(self::SEED_BYTES), $e['ct'])));
        } catch (\Throwable $e) {
            $add('exception', false, get_class($e) . ': ' . $e->getMessage());
        }
        return $rows;
    }
}
