<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Service;

use Scheb\TwoFactorBundle\Model\Totp\TotpConfiguration;
use Scheb\TwoFactorBundle\Model\Totp\TotpConfigurationInterface;
use Scheb\TwoFactorBundle\Model\Totp\TwoFactorInterface;

/**
 * Stands in for the user while a secret isn't confirmed yet, so it never
 * touches the entity.
 *
 * @internal
 */
final readonly class PendingTotpUser implements TwoFactorInterface
{
    public function __construct(
        private string $username,
        #[\SensitiveParameter] private string $secret,
    ) {
    }

    public function isTotpAuthenticationEnabled(): bool
    {
        return true;
    }

    public function getTotpAuthenticationUsername(): string
    {
        return $this->username;
    }

    public function getTotpAuthenticationConfiguration(): TotpConfigurationInterface
    {
        return new TotpConfiguration($this->secret, TotpConfiguration::ALGORITHM_SHA1, 30, 6);
    }
}
