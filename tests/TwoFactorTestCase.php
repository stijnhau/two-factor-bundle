<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use OTPHP\TOTP;
use Stijnhau\TwoFactorBundle\Tests\App\EventLog;
use Stijnhau\TwoFactorBundle\Tests\App\User;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Clock\NativeClock;

abstract class TwoFactorTestCase extends WebTestCase
{
    protected const string SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    protected const string RECOVERY_CODE = 'AAAAA-BBBBB-CCCCC-DDDDD';

    protected KernelBrowser $client;

    protected function setUp(): void
    {
        $this->client = static::createClient();
        $this->client->disableReboot();
        $tool = new SchemaTool($this->em());
        $tool->dropDatabase();
        $tool->createSchema($this->em()->getMetadataFactory()->getAllMetadata());
    }

    protected function em(): EntityManagerInterface
    {
        return static::getContainer()->get(EntityManagerInterface::class);
    }

    protected function user(bool $twoFactor = true): User
    {
        $user = new User('a@example.com');
        if ($twoFactor) {
            $user->enableTwoFactor(self::SECRET, [self::RECOVERY_CODE, 'EEEEE-FFFFF-00000-11111']);
        }
        $this->em()->persist($user);
        $this->em()->flush();

        return $user;
    }

    protected function reload(): User
    {
        $this->em()->clear();

        return $this->em()->getRepository(User::class)->findOneBy([]);
    }

    protected function code(string $secret = self::SECRET): string
    {
        return TOTP::createFromSecret($secret, new NativeClock())->now();
    }

    protected function logIn(): void
    {
        $this->client->request('POST', '/login', ['_username' => 'a@example.com', '_password' => 'secret']);
    }

    protected function submitCode(string $code): void
    {
        $this->client->request('POST', '/2fa_check', ['_auth_code' => $code]);
    }

    protected function assertSignedIn(bool $signedIn): void
    {
        $this->client->request('GET', '/home');
        $signedIn ? self::assertStringContainsString('signed_in_user=a@example.com', (string) $this->client->getResponse()->getContent()) : self::assertResponseRedirects('http://localhost/2fa');
    }

    /** @return list<string> */
    protected function events(): array
    {
        return static::getContainer()->get(EventLog::class)->events;
    }
}
