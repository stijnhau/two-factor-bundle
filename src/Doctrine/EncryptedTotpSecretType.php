<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Doctrine;

use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\DBAL\Types\Exception\ValueNotConvertible;
use Doctrine\DBAL\Types\Type;

/**
 * Encrypts the authenticator secret in the database (libsodium secretbox,
 * authenticated), so a stolen dump alone can't produce valid codes. The
 * bundle registers it and hands it the key (encryption_key).
 *
 * encrypt() and decrypt() are public for an app's data migration.
 */
final class EncryptedTotpSecretType extends Type
{
    public const string NAME = 'encrypted_totp_secret';

    /** @var (\Closure(): string)|null */
    private static ?\Closure $key = null;

    /**
     * Doctrine makes types itself, without the service container.
     *
     * @internal
     *
     * @param \Closure(): string $key base64, read when first needed
     */
    public static function useKey(\Closure $key): void
    {
        self::$key = $key;
    }

    public function getSQLDeclaration(array $column, AbstractPlatform $platform): string
    {
        $column['length'] ??= 255;

        return $platform->getStringTypeDeclarationSQL($column);
    }

    public function convertToDatabaseValue(mixed $value, AbstractPlatform $platform): ?string
    {
        return null === $value ? null : self::encrypt($value);
    }

    public function convertToPHPValue(mixed $value, AbstractPlatform $platform): ?string
    {
        return null === $value ? null : self::decrypt($value);
    }

    public static function encrypt(#[\SensitiveParameter] string $plaintext): string
    {
        $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce.sodium_crypto_secretbox($plaintext, $nonce, self::key()));
    }

    /**
     * @throws ValueNotConvertible for anything this key didn't encrypt, a plaintext secret included
     */
    public static function decrypt(string $stored): string
    {
        $raw = base64_decode($stored, true);
        if (false === $raw || \strlen($raw) <= \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            throw self::unreadable();
        }

        $plaintext = sodium_crypto_secretbox_open(
            substr($raw, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($raw, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            self::key(),
        );

        return false === $plaintext ? throw self::unreadable() : $plaintext;
    }

    /** Without the stored value: this message ends up in logs. */
    private static function unreadable(): ValueNotConvertible
    {
        return ValueNotConvertible::new('(hidden)', self::NAME, 'wrong encryption key, or not an encrypted secret');
    }

    private static function key(): string
    {
        $encoded = null === self::$key ? '' : (self::$key)();
        if ('' === $encoded) {
            throw new \LogicException('stijnhau_two_factor.encryption_key is empty. Generate one with "bin/console stijnhau:two-factor:generate-key".');
        }
        $key = base64_decode($encoded, true);
        if (false === $key || \SODIUM_CRYPTO_SECRETBOX_KEYBYTES !== \strlen($key)) {
            throw new \LogicException(\sprintf('stijnhau_two_factor.encryption_key must be %d bytes, base64-encoded.', \SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
        }

        return $key;
    }
}
