<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Security;

use Doctrine\ORM\EntityManagerInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Backup\BackupCodeManagerInterface;
use Stijnhau\TwoFactorBundle\Event\RecoveryCodeUsedEvent;
use Stijnhau\TwoFactorBundle\Model\TwoFactorUserInterface;

/**
 * scheb asks this whether a code entered at login is a recovery code.
 */
final readonly class RecoveryCodeManager implements BackupCodeManagerInterface
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private EventDispatcherInterface $dispatcher,
    ) {
    }

    public function isBackupCode(object $user, #[\SensitiveParameter] string $code): bool
    {
        return $user instanceof TwoFactorUserInterface && $user->isBackupCode($code);
    }

    public function invalidateBackupCode(object $user, #[\SensitiveParameter] string $code): void
    {
        if (!$user instanceof TwoFactorUserInterface) {
            return;
        }
        $user->invalidateBackupCode($code);
        $this->entityManager->flush();
        $this->dispatcher->dispatch(new RecoveryCodeUsedEvent($user));
    }
}
