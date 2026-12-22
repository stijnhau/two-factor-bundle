<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Service;

/**
 * One-time codes that stand in for the authenticator app when it's lost.
 * Shown once, when generated; only salted hashes are stored.
 */
final class RecoveryCodes
{
    public const int COUNT = 10;

    /** 80 bits: can't be enumerated from a leaked hash. */
    private const int BYTES = 10;

    /** The codes are random, so the hash needn't be slower than this; a wrong code is checked against all of them. */
    private const int BCRYPT_COST = 10;

    /**
     * @return list<string> like 0A1B2-C3D4E-5F607-18293
     */
    public static function generate(): array
    {
        $codes = [];
        for ($i = 0; $i < self::COUNT; ++$i) {
            $codes[] = implode('-', str_split(strtoupper(bin2hex(random_bytes(self::BYTES))), 5));
        }

        return $codes;
    }

    public static function hash(#[\SensitiveParameter] string $code): string
    {
        return password_hash(self::normalize($code), \PASSWORD_BCRYPT, ['cost' => self::BCRYPT_COST]);
    }

    /**
     * Case, dashes and spaces don't matter. Besides hash()'s bcrypt this
     * accepts the unsalted SHA-256 digests the games stored earlier: of the
     * code without dashes, or of XXXXXXXX-XXXXXXXX with its dash.
     */
    public static function matches(#[\SensitiveParameter] string $code, string $hash): bool
    {
        $code = self::normalize($code);
        if ('' === $code) {
            return false;
        }
        if (str_starts_with($hash, '$')) {
            return password_verify($code, $hash);
        }

        return hash_equals($hash, hash('sha256', $code))
            || (16 === \strlen($code) && hash_equals($hash, hash('sha256', implode('-', str_split($code, 8)))));
    }

    private static function normalize(#[\SensitiveParameter] string $code): string
    {
        return strtoupper((string) preg_replace('/[\s-]+/', '', $code));
    }
}
