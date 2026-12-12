<?php
declare(strict_types=1);

namespace Bakkuappu\Crypt;

use RuntimeException;

/**
 * Shamir secret sharing over GF(256), 2 of 3, for a 32-byte private key (post-quantum seed,
 * X25519 private key or master key). Same scheme as Tegatai Secure's recovery shares.
 *
 * Share text: BKS1-<type>-<key id>-<split id>-<index>-<share, base32 in groups of 4>-<check>
 *   type     P = post-quantum private key, S = X25519 private key, M = master key
 *   key id   8 hex digits that identify the key (checked again after restoring)
 *   split id 4 random hex digits per split, so shares of two different printouts are not mixed
 *   check    first 4 hex digits of SHA-256 of everything before it (typing errors)
 * Any two shares of one split give back the key; one share alone reveals nothing about it.
 */
final class Shares
{
    public const array TYPES = ['P' => 'post-quantum private key', 'S' => 'X25519 private key', 'M' => 'master key'];

    private const string B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /** @var list<int> */
    private static array $exp = [];
    /** @var list<int> */
    private static array $log = [];

    private static function tables(): void
    {
        if (self::$exp !== []) return;
        self::$exp = array_fill(0, 512, 0);
        self::$log = array_fill(0, 256, 0);
        $x = 1;
        for ($i = 0; $i < 255; $i++) {
            self::$exp[$i] = $x;
            self::$log[$x] = $i;
            // Multiply by the generator 3 in GF(2^8) with the AES polynomial 0x11b
            $x2 = $x << 1;
            if ($x2 & 0x100) $x2 ^= 0x11b;
            $x = $x2 ^ $x;
        }
        for ($i = 255; $i < 512; $i++) self::$exp[$i] = self::$exp[$i - 255];
    }

    private static function mul(int $a, int $b): int
    {
        if ($a === 0 || $b === 0) return 0;
        return self::$exp[self::$log[$a] + self::$log[$b]];
    }

    private static function div(int $a, int $b): int
    {
        if ($a === 0) return 0;
        return self::$exp[(self::$log[$a] - self::$log[$b] + 255) % 255];
    }

    /** @return array<int,string> x => share bytes (x = 1, 2, 3) */
    private static function split(#[\SensitiveParameter] string $secret): array
    {
        self::tables();
        $coef = random_bytes(strlen($secret));
        $out = [1 => '', 2 => '', 3 => ''];
        for ($i = 0, $n = strlen($secret); $i < $n; $i++) {
            $s = ord($secret[$i]);
            $a = ord($coef[$i]);
            foreach ([1, 2, 3] as $x) $out[$x] .= chr($s ^ self::mul($a, $x));
        }
        sodium_memzero($coef);
        return $out;
    }

    private static function combine(int $x1, string $y1, int $x2, string $y2): string
    {
        self::tables();
        $d = $x1 ^ $x2;
        $l1 = self::div($x2, $d);
        $l2 = self::div($x1, $d);
        $out = '';
        for ($i = 0, $n = strlen($y1); $i < $n; $i++) {
            $out .= chr(self::mul(ord($y1[$i]), $l1) ^ self::mul(ord($y2[$i]), $l2));
        }
        return $out;
    }

    private static function b32enc(string $bin): string
    {
        $bits = '';
        foreach (str_split($bin) as $c) $bits .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        $bits = str_pad($bits, (int) ceil(strlen($bits) / 5) * 5, '0');
        $out = '';
        foreach (str_split($bits, 5) as $chunk) $out .= self::B32[bindec($chunk)];
        return $out;
    }

    private static function b32dec(string $txt, int $len): ?string
    {
        $bits = '';
        foreach (str_split($txt) as $c) {
            $p = strpos(self::B32, $c);
            if ($p === false) return null;
            $bits .= str_pad(decbin($p), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split(substr($bits, 0, $len * 8), 8) as $byte) $out .= chr(bindec($byte));
        return strlen($out) === $len ? $out : null;
    }

    /**
     * Key id written into the shares: derived from the public part (P, S) or from the key ID
     * of the master key (M), so it reveals nothing about the key.
     */
    public static function keyId(string $type, #[\SensitiveParameter] string $secret): string
    {
        return match ($type) {
            'P' => strtoupper(substr(hash('sha256', PQ::publicKey($secret)), 0, 8)),
            'S' => strtoupper(substr(hash('sha256', sodium_crypto_box_publickey_from_secretkey($secret)), 0, 8)),
            'M' => strtoupper(substr(KeyRing::id($secret), 0, 8)),
            default => throw new RuntimeException('Unknown key type.'),
        };
    }

    /**
     * Three share texts for a 32-byte key.
     *
     * @return array<int,string>
     */
    public static function create(string $type, #[\SensitiveParameter] string $secret): array
    {
        if (!isset(self::TYPES[$type]) || strlen($secret) !== 32) throw new RuntimeException('Only 32-byte keys can be split.');
        $kid = self::keyId($type, $secret);
        $sid = strtoupper(bin2hex(random_bytes(2)));
        $out = [];
        foreach (self::split($secret) as $x => $y) {
            $body = 'BKS1-' . $type . '-' . $kid . '-' . $sid . '-' . $x . '-' . implode('-', str_split(self::b32enc($y), 4));
            $out[$x] = $body . '-' . strtoupper(substr(hash('sha256', $body), 0, 4));
        }
        return $out;
    }

    /**
     * @return array{type:string,kid:string,sid:string,x:int,y:string}
     */
    private static function parse(string $text): array
    {
        $t = strtoupper((string) preg_replace('/\s+/', '', $text));
        // Forgive look-alike characters when typed from paper: hex fields use 0/1, base32 uses O/I/B
        $parts = explode('-', $t);
        if (count($parts) === 19) {
            foreach ([2, 3, 18] as $i) $parts[$i] = strtr($parts[$i], 'OIL', '011');
            for ($i = 5; $i <= 17; $i++) $parts[$i] = strtr($parts[$i], '018', 'OIB');
            $t = implode('-', $parts);
        }
        if (!preg_match('/^BKS1-([PSM])-([0-9A-F]{8})-([0-9A-F]{4})-([1-3])-((?:[A-Z2-7]{4}-){12}[A-Z2-7]{4})-([0-9A-F]{4})$/', $t, $m)) {
            throw new RuntimeException('This is not a complete Bakkuappu key share (BKS1-...).');
        }
        if (strtoupper(substr(hash('sha256', substr($t, 0, -5)), 0, 4)) !== $m[6]) {
            throw new RuntimeException('The check digits of a share do not match: please compare it with the sheet again (typing error).');
        }
        $y = self::b32dec(str_replace('-', '', $m[5]), 32);
        if ($y === null) throw new RuntimeException('This is not a complete Bakkuappu key share (BKS1-...).');
        return ['type' => $m[1], 'kid' => $m[2], 'sid' => $m[3], 'x' => (int) $m[4], 'y' => $y];
    }

    /**
     * Key from two share texts.
     *
     * @return array{type:string,secret:string}
     */
    public static function restore(string $text1, string $text2): array
    {
        $a = self::parse($text1);
        $b = self::parse($text2);
        if ($a['type'] !== $b['type'] || $a['kid'] !== $b['kid'] || $a['sid'] !== $b['sid']) {
            throw new RuntimeException('The two shares come from different sheets. Use two shares of the same sheet.');
        }
        if ($a['x'] === $b['x']) {
            throw new RuntimeException('Both shares have the same number. Two different shares are needed.');
        }
        $secret = self::combine($a['x'], $a['y'], $b['x'], $b['y']);
        if (!hash_equals($a['kid'], self::keyId($a['type'], $secret))) {
            throw new RuntimeException('The shares do not give the expected key (key ID mismatch).');
        }
        return ['type' => $a['type'], 'secret' => $secret];
    }
}
