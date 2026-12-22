<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Service;

use Doctrine\ORM\EntityManagerInterface;
use Psr\EventDispatcher\EventDispatcherInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\Totp\TotpAuthenticatorInterface;
use Stijnhau\TwoFactorBundle\Event\RecoveryCodesRegeneratedEvent;
use Stijnhau\TwoFactorBundle\Event\TwoFactorDisabledEvent;
use Stijnhau\TwoFactorBundle\Event\TwoFactorEnabledEvent;
use Stijnhau\TwoFactorBundle\Exception\TwoFactorError;
use Stijnhau\TwoFactorBundle\Exception\TwoFactorException;
use Stijnhau\TwoFactorBundle\Model\TwoFactorUserInterface;
use Stijnhau\TwoFactorBundle\Security\AttemptLimiter;
use Stijnhau\TwoFactorBundle\Security\RecoveryCodeManager;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

/**
 * Turning two-factor login on and off, for the app's settings page.
 *
 * A session alone shouldn't be enough to change any of this: check the
 * password, or a code with verify(), before disable() and
 * regenerateRecoveryCodes().
 */
final readonly class TwoFactorSettings
{
    private const string SESSION_KEY = 'stijnhau_two_factor.pending';

    public function __construct(
        private TotpAuthenticatorInterface $totp,
        private EntityManagerInterface $entityManager,
        private EventDispatcherInterface $dispatcher,
        private RecoveryCodeManager $recoveryCodes,
        private AttemptLimiter $attempts,
        #[\SensitiveParameter] private string $encryptionKey,
    ) {
    }

    /** False while there's no encryption key: hide the setup. */
    public function isAvailable(): bool
    {
        return '' !== $this->encryptionKey;
    }

    /**
     * The secret to scan. It stays in the session until enable(), so a
     * reload or a mistyped code doesn't invalidate the one already scanned.
     *
     * @throws TwoFactorException AlreadyEnabled
     */
    public function start(TwoFactorUserInterface $user, SessionInterface $session): TwoFactorSetup
    {
        $this->assertDisabled($user);

        $secret = $this->pendingSecret($user, $session);
        if (null === $secret) {
            $secret = $this->totp->generateSecret();
            // With whose it is: the next user of this session gets another.
            $session->set(self::SESSION_KEY, ['user' => $user->getUserIdentifier(), 'secret' => $secret]);
        }

        return new TwoFactorSetup($secret, $this->totp->getQRContent($this->pendingUser($user, $secret)));
    }

    /**
     * Turns it on once $code proves the authenticator app has the secret.
     *
     * @return list<string> the recovery codes: show them now, they can't be read back
     *
     * @throws TwoFactorException AlreadyEnabled, SetupExpired, InvalidCode
     */
    public function enable(TwoFactorUserInterface $user, SessionInterface $session, #[\SensitiveParameter] string $code): array
    {
        $this->assertDisabled($user);

        $secret = $this->pendingSecret($user, $session) ?? throw new TwoFactorException(TwoFactorError::SetupExpired);
        if (!$this->totp->checkCode($this->pendingUser($user, $secret), $code)) {
            throw new TwoFactorException(TwoFactorError::InvalidCode);
        }

        $codes = RecoveryCodes::generate();
        $user->enableTwoFactor($secret, $codes);
        $this->entityManager->flush();
        $this->dispatcher->dispatch(new TwoFactorEnabledEvent($user));
        // Last: if a listener fails and the app rolls back, the scanned secret still works.
        $session->remove(self::SESSION_KEY);

        return $codes;
    }

    public function disable(TwoFactorUserInterface $user): void
    {
        $user->disableTwoFactor();
        $this->entityManager->flush();
        $this->dispatcher->dispatch(new TwoFactorDisabledEvent($user));
    }

    /**
     * @return list<string> the new codes; the old ones stop working
     *
     * @throws TwoFactorException NotEnabled
     */
    public function regenerateRecoveryCodes(TwoFactorUserInterface $user): array
    {
        $this->assertEnabled($user);

        $codes = RecoveryCodes::generate();
        $user->setBackupCodes($codes);
        $this->entityManager->flush();
        $this->dispatcher->dispatch(new RecoveryCodesRegeneratedEvent($user));

        return $codes;
    }

    /**
     * Asks a signed-in user for a code again: the authenticator's, or a
     * recovery code, which is used up. Counts towards the attempt limit.
     *
     * @throws TwoFactorException NotEnabled, TooManyAttempts, InvalidCode
     */
    public function verify(TwoFactorUserInterface $user, #[\SensitiveParameter] string $code): void
    {
        $this->assertEnabled($user);

        $retryAfter = $this->attempts->consume($user->getUserIdentifier());
        if (null !== $retryAfter) {
            throw new TwoFactorException(TwoFactorError::TooManyAttempts, $retryAfter);
        }
        if ($this->totp->checkCode($user, $code)) {
            return;
        }
        if (!$this->recoveryCodes->isBackupCode($user, $code)) {
            throw new TwoFactorException(TwoFactorError::InvalidCode);
        }
        $this->recoveryCodes->invalidateBackupCode($user, $code);
    }

    private function pendingSecret(TwoFactorUserInterface $user, SessionInterface $session): ?string
    {
        $pending = $session->get(self::SESSION_KEY);

        return \is_array($pending) && $user->getUserIdentifier() === ($pending['user'] ?? null) ? $pending['secret'] : null;
    }

    private function pendingUser(TwoFactorUserInterface $user, #[\SensitiveParameter] string $secret): PendingTotpUser
    {
        return new PendingTotpUser((string) $user->getTotpAuthenticationUsername(), $secret);
    }

    private function assertEnabled(TwoFactorUserInterface $user): void
    {
        if (!$user->isTwoFactorEnabled()) {
            throw new TwoFactorException(TwoFactorError::NotEnabled);
        }
    }

    private function assertDisabled(TwoFactorUserInterface $user): void
    {
        if ($user->isTwoFactorEnabled()) {
            throw new TwoFactorException(TwoFactorError::AlreadyEnabled);
        }
    }
}
