<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests;

use Stijnhau\TwoFactorBundle\Exception\TwoFactorError;
use Stijnhau\TwoFactorBundle\Exception\TwoFactorException;
use Stijnhau\TwoFactorBundle\Service\TwoFactorSettings;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Contracts\Translation\TranslatorInterface;

final class TwoFactorSettingsTest extends TwoFactorTestCase
{
    private TwoFactorSettings $settings;
    private Session $session;

    protected function setUp(): void
    {
        parent::setUp();
        $this->settings = static::getContainer()->get('test.two_factor_settings');
        $this->session = new Session(new MockArraySessionStorage());
    }

    public function testSettingUp(): void
    {
        $user = $this->user(twoFactor: false);

        $setup = $this->settings->start($user, $this->session);
        self::assertStringStartsWith('otpauth://totp/Test%20App', $setup->uri);
        self::assertStringContainsString('a%40example.com', $setup->uri);
        self::assertStringStartsWith('<svg', $setup->qrCodeSvg());
        self::assertSame($setup->secret, $this->settings->start($user, $this->session)->secret, 'a reload keeps the secret');
        self::assertNull($user->getTotpSecret(), 'nothing is on the account yet');

        $this->assertRefused(TwoFactorError::InvalidCode, fn () => $this->settings->enable($user, $this->session, '000000'));
        self::assertFalse($this->reload()->isTwoFactorEnabled());

        $user = $this->reload();
        $codes = $this->settings->enable($user, $this->session, $this->code($setup->secret));
        self::assertCount(10, array_unique($codes));
        self::assertSame(['TwoFactorEnabledEvent'], $this->events());

        $user = $this->reload();
        self::assertTrue($user->isTwoFactorEnabled());
        self::assertSame($setup->secret, $user->getTotpSecret());
        self::assertTrue($user->isBackupCode($codes[9]));
        $this->assertRefused(TwoFactorError::AlreadyEnabled, fn () => $this->settings->start($user, $this->session));
    }

    public function testAPendingSetupBelongsToOneUser(): void
    {
        $user = $this->user(twoFactor: false);
        $secret = $this->settings->start($user, $this->session)->secret;
        $other = new App\User('b@example.com');

        $this->assertRefused(TwoFactorError::SetupExpired, fn () => $this->settings->enable($other, $this->session, $this->code($secret)));
        self::assertNotSame($secret, $this->settings->start($other, $this->session)->secret);
    }

    public function testTurningOffForgetsEverything(): void
    {
        $this->settings->disable($this->user());

        $user = $this->reload();
        self::assertFalse($user->isTwoFactorEnabled());
        self::assertNull($user->getTotpSecret());
        self::assertSame(0, $user->getRemainingBackupCodeCount());
        self::assertSame(['TwoFactorDisabledEvent'], $this->events());
        $this->assertRefused(TwoFactorError::NotEnabled, fn () => $this->settings->regenerateRecoveryCodes($user));
        $this->assertRefused(TwoFactorError::NotEnabled, fn () => $this->settings->verify($user, '000000'));
    }

    public function testNewRecoveryCodesReplaceTheOldOnes(): void
    {
        $codes = $this->settings->regenerateRecoveryCodes($this->user());

        $user = $this->reload();
        self::assertSame(10, $user->getRemainingBackupCodeCount());
        self::assertTrue($user->isBackupCode($codes[0]));
        self::assertFalse($user->isBackupCode(self::RECOVERY_CODE));
        self::assertSame(['RecoveryCodesRegeneratedEvent'], $this->events());
    }

    public function testVerifyingTakesEitherCodeAndIsLimited(): void
    {
        $user = $this->user();
        $this->settings->verify($user, $this->code());
        $this->settings->verify($user, self::RECOVERY_CODE);
        self::assertSame(1, $this->reload()->getRemainingBackupCodeCount());

        $user = $this->reload();
        $this->assertRefused(TwoFactorError::InvalidCode, fn () => $this->settings->verify($user, self::RECOVERY_CODE));
        $this->assertRefused(TwoFactorError::InvalidCode, fn () => $this->settings->verify($user, ''));
        $this->assertRefused(TwoFactorError::InvalidCode, fn () => $this->settings->verify($user, '000000'));
        $e = $this->assertRefused(TwoFactorError::TooManyAttempts, fn () => $this->settings->verify($user, $this->code()));
        self::assertGreaterThan(0, $e->retryAfter);

        // The same allowance as at login.
        $this->logIn();
        $this->submitCode($this->code());
        $this->assertSignedIn(false);
    }

    public function testErrorsAreTranslated(): void
    {
        $translator = static::getContainer()->get(TranslatorInterface::class);
        foreach (TwoFactorError::cases() as $error) {
            $e = new TwoFactorException($error);
            self::assertSame($error->value, $e->trans($translator, 'en'));
            self::assertNotSame($error->value, $e->trans($translator, 'nl'));
            self::assertNotSame($error->value, $e->trans($translator, 'fr'));
        }
    }

    private function assertRefused(TwoFactorError $reason, \Closure $action): TwoFactorException
    {
        try {
            $action();
        } catch (TwoFactorException $e) {
            self::assertSame($reason, $e->reason);

            return $e;
        }
        self::fail('Expected '.$reason->name);
    }
}
