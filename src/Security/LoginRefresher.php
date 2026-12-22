<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Security;

use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Condition\TwoFactorConditionInterface;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Logs the signed-in user in again without asking for a code: after they
 * changed their password or address, which would otherwise end this session.
 * Security::login() on its own starts the two-factor challenge over.
 */
final class LoginRefresher implements TwoFactorConditionInterface
{
    private bool $refreshing = false;

    public function __construct(
        private readonly Security $security,
        private readonly TokenStorageInterface $tokenStorage,
    ) {
    }

    public function refresh(UserInterface $user, ?string $authenticator = null, ?string $firewall = null): ?Response
    {
        $token = $this->tokenStorage->getToken();
        // The same object, not the same identifier: that may be what changed.
        if (null === $token || $token instanceof TwoFactorTokenInterface || $token->getUser() !== $user) {
            throw new \LogicException('Only the user who is fully signed in can be logged in again.');
        }

        $this->refreshing = true;
        try {
            return $this->security->login($user, $authenticator, $firewall);
        } finally {
            $this->refreshing = false;
        }
    }

    public function shouldPerformTwoFactorAuthentication(AuthenticationContextInterface $context): bool
    {
        return !$this->refreshing;
    }
}
