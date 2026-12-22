<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests;

final class LoginTest extends TwoFactorTestCase
{
    public function testWithoutTwoFactorThePasswordIsEnough(): void
    {
        $this->user(twoFactor: false);
        $this->logIn();

        $this->assertSignedIn(true);
    }

    public function testWithTwoFactorNothingOpensUntilTheCodeIsRight(): void
    {
        $this->user();
        $this->logIn();
        $this->assertSignedIn(false);

        $this->submitCode('000000');
        $this->assertSignedIn(false);

        $this->submitCode($this->code());
        $this->assertSignedIn(true);
    }

    public function testTheChallengePageKnowsNobodyIsSignedInYet(): void
    {
        $this->user();
        $this->logIn();

        $this->client->request('GET', '/2fa');
        self::assertSame('challenge|app.user=a@example.com|signed_in_user=none|pending=yes', $this->client->getResponse()->getContent());

        $this->submitCode($this->code());
        $this->client->request('GET', '/home');
        self::assertSame('home|app.user=a@example.com|signed_in_user=a@example.com|pending=no', $this->client->getResponse()->getContent());
    }

    public function testARecoveryCodeWorksOnce(): void
    {
        $this->user();
        $this->logIn();
        $this->submitCode(strtolower(self::RECOVERY_CODE));
        $this->assertSignedIn(true);
        self::assertSame(['RecoveryCodeUsedEvent'], $this->events());
        self::assertSame(1, $this->reload()->getRemainingBackupCodeCount());

        $this->client->request('GET', '/logout');
        $this->logIn();
        $this->submitCode(self::RECOVERY_CODE);
        $this->assertSignedIn(false);
    }

    public function testGuessingIsCutOffEvenForTheRightCode(): void
    {
        $this->user();
        $this->logIn();
        for ($i = 0; $i < 5; ++$i) {
            $this->submitCode('000000');
        }
        $this->submitCode($this->code());

        $this->assertSignedIn(false);
    }

    public function testRefreshingTheLoginDoesNotAskForACodeAgain(): void
    {
        $this->user();
        $this->logIn();
        $this->submitCode($this->code());

        $this->client->request('GET', '/refresh');
        self::assertResponseIsSuccessful();
        $this->assertSignedIn(true);

        // What Security::login() does on its own.
        $this->client->request('GET', '/relogin');
        $this->assertSignedIn(false);
    }

    public function testAPendingLoginCannotReachTheRefresh(): void
    {
        $this->user();
        $this->logIn();
        $this->client->request('GET', '/refresh');

        self::assertResponseRedirects('http://localhost/2fa');
        self::assertSame('secret', $this->reload()->password);
    }
}
