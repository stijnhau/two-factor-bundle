<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Model;

use Scheb\TwoFactorBundle\Model\BackupCodeInterface;
use Scheb\TwoFactorBundle\Model\Totp\TwoFactorInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * The app's user. TwoFactorTrait implements everything but getUserIdentifier().
 */
interface TwoFactorUserInterface extends UserInterface, TwoFactorInterface, BackupCodeInterface
{
    public function isTwoFactorEnabled(): bool;

    /**
     * @param list<string> $recoveryCodes in plaintext; only their hashes are kept
     */
    public function enableTwoFactor(#[\SensitiveParameter] string $secret, #[\SensitiveParameter] array $recoveryCodes): void;

    /** Forgets the secret and the recovery codes too. */
    public function disableTwoFactor(): void;

    /**
     * Replaces every recovery code.
     *
     * @param list<string> $plaintextCodes only their hashes are kept
     */
    public function setBackupCodes(#[\SensitiveParameter] array $plaintextCodes): static;

    public function getRemainingBackupCodeCount(): int;
}
