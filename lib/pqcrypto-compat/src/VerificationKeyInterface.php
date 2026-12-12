<?php
// phpcs:disable -- Bundled third-party library (paragonie/pqcrypto_compat 7df98ed, ISC license), code unchanged apart from this line
declare(strict_types=1);
namespace ParagonIE\PQCrypto;

interface VerificationKeyInterface
{
    public function bytes(): string;
    public function verify(SignatureInterface $signature, string $message, string $ctx = ''): bool;
}
