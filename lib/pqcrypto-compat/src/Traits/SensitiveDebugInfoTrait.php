<?php
// phpcs:disable -- Bundled third-party library (paragonie/pqcrypto_compat 7df98ed, ISC license), code unchanged apart from this line
declare(strict_types=1);
namespace ParagonIE\PQCrypto\Traits;

trait SensitiveDebugInfoTrait
{
    /**
     * Hide secret material from var_dump() and print_r()
     */
    public function __debugInfo(): array
    {
        return [];
    }
}
