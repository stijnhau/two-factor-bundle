<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Model;

use Doctrine\ORM\Mapping as ORM;
use Scheb\TwoFactorBundle\Model\Totp\TotpConfiguration;
use Scheb\TwoFactorBundle\Model\Totp\TotpConfigurationInterface;
use Stijnhau\TwoFactorBundle\Doctrine\EncryptedTotpSecretType;
use Stijnhau\TwoFactorBundle\Service\RecoveryCodes;

/**
 * Two-factor state on the app's user entity (TwoFactorUserInterface): the
 * columns totp_secret, totp_enabled and backup_codes.
 */
trait TwoFactorTrait
{
    /** Base32. Plaintext here, encrypted in the database. */
    #[ORM\Column(type: EncryptedTotpSecretType::NAME, length: 255, nullable: true)]
    private ?string $totpSecret = null;

    #[ORM\Column]
    private bool $totpEnabled = false;

    /** @var list<string> hashes of the unused recovery codes, see RecoveryCodes */
    #[ORM\Column(type: 'json')]
    private array $backupCodes = [];

    public function isTwoFactorEnabled(): bool
    {
        return $this->totpEnabled && null !== $this->totpSecret;
    }

    public function enableTwoFactor(#[\SensitiveParameter] string $secret, #[\SensitiveParameter] array $recoveryCodes): void
    {
        $this->totpSecret = $secret;
        $this->totpEnabled = true;
        $this->setBackupCodes($recoveryCodes);
    }

    public function disableTwoFactor(): void
    {
        $this->totpSecret = null;
        $this->totpEnabled = false;
        $this->backupCodes = [];
    }

    public function getTotpSecret(): ?string
    {
        return $this->totpSecret;
    }

    public function isTotpAuthenticationEnabled(): bool
    {
        return $this->isTwoFactorEnabled();
    }

    /** The account name an authenticator app shows. */
    public function getTotpAuthenticationUsername(): string
    {
        return $this->getUserIdentifier();
    }

    public function getTotpAuthenticationConfiguration(): ?TotpConfigurationInterface
    {
        return null === $this->totpSecret ? null : new TotpConfiguration($this->totpSecret, TotpConfiguration::ALGORITHM_SHA1, 30, 6);
    }

    public function setBackupCodes(#[\SensitiveParameter] array $plaintextCodes): static
    {
        $this->backupCodes = array_map(RecoveryCodes::hash(...), array_values($plaintextCodes));

        return $this;
    }

    public function getRemainingBackupCodeCount(): int
    {
        return \count($this->backupCodes);
    }

    public function isBackupCode(#[\SensitiveParameter] string $code): bool
    {
        return array_any($this->backupCodes, static fn (string $hash): bool => RecoveryCodes::matches($code, $hash));
    }

    public function invalidateBackupCode(#[\SensitiveParameter] string $code): void
    {
        $this->backupCodes = array_values(array_filter(
            $this->backupCodes,
            static fn (string $hash): bool => !RecoveryCodes::matches($code, $hash),
        ));
    }
}
