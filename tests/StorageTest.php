<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests;

use Doctrine\DBAL\Types\ConversionException;
use Stijnhau\TwoFactorBundle\Doctrine\EncryptedTotpSecretType;
use Stijnhau\TwoFactorBundle\Service\RecoveryCodes;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Component\Console\Tester\CommandTester;

final class StorageTest extends TwoFactorTestCase
{
    public function testTheSecretIsEncryptedInTheDatabaseOnly(): void
    {
        $this->user();
        $row = $this->em()->getConnection()->fetchAssociative('SELECT totp_secret, backup_codes FROM app_user');

        self::assertStringNotContainsString(self::SECRET, $row['totp_secret']);
        self::assertSame(self::SECRET, EncryptedTotpSecretType::decrypt($row['totp_secret']));
        self::assertSame(self::SECRET, $this->reload()->getTotpSecret());
        self::assertStringNotContainsString('AAAAA', $row['backup_codes']);
    }

    /** The format Crime-life has in production: base64(nonce . secretbox). */
    public function testItReadsWhatCrimeLifeStored(): void
    {
        $nonce = str_repeat("\x01", 24);
        $stored = base64_encode($nonce.sodium_crypto_secretbox(self::SECRET, $nonce, str_repeat("\0", 32)));

        self::assertSame(self::SECRET, EncryptedTotpSecretType::decrypt($stored));
    }

    public function testATamperedOrPlaintextSecretIsRefusedWithoutLeakingIt(): void
    {
        $raw = base64_decode(EncryptedTotpSecretType::encrypt(self::SECRET));
        $raw[-1] = \chr(\ord($raw[-1]) ^ 1);
        foreach ([base64_encode($raw), self::SECRET, ''] as $stored) {
            try {
                EncryptedTotpSecretType::decrypt($stored);
                self::fail('Expected a ConversionException');
            } catch (ConversionException $e) {
                self::assertStringNotContainsString(self::SECRET, $e->getMessage());
            }
        }
    }

    public function testRecoveryCodesFromTheGamesKeepWorking(): void
    {
        $code = 'AAAAA-BBBBB-CCCCC-DDDDD';
        foreach ([$code, strtolower($code), 'AAAAABBBBBCCCCCDDDDD', ' aaaaa bbbbb ccccc ddddd '] as $typed) {
            self::assertTrue(RecoveryCodes::matches($typed, RecoveryCodes::hash($code)), $typed);
            self::assertTrue(RecoveryCodes::matches($typed, hash('sha256', 'AAAAABBBBBCCCCCDDDDD')), $typed);
        }
        // CityWars: with the dash.
        foreach (['0A1B2C3D-4E5F6071', '0a1b2c3d4e5f6071'] as $typed) {
            self::assertTrue(RecoveryCodes::matches($typed, hash('sha256', '0A1B2C3D-4E5F6071')), $typed);
        }
        self::assertFalse(RecoveryCodes::matches('AAAAA-BBBBB-CCCCC-DDDDE', RecoveryCodes::hash($code)));
        self::assertFalse(RecoveryCodes::matches('', hash('sha256', '')));
        self::assertMatchesRegularExpression('/^[0-9A-F]{5}(-[0-9A-F]{5}){3}$/', RecoveryCodes::generate()[0]);
    }

    public function testTheCommandPrintsAUsableKey(): void
    {
        $tester = new CommandTester(new Application(static::$kernel)->find('stijnhau:two-factor:generate-key'));
        $tester->execute([]);

        self::assertMatchesRegularExpression('/^TOTP_ENCRYPTION_KEY=[A-Za-z0-9+\/]{43}=$/', trim($tester->getDisplay()));
    }
}
