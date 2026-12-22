<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Security;

use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvent;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;

/**
 * Caps the codes tried for one account, at login and in
 * TwoFactorSettings::verify() together: a 6-digit code falls to unlimited
 * guessing in hours. Keyed by user identifier, not IP - whoever gets here
 * already has the password, and may use many addresses.
 */
final readonly class AttemptLimiter
{
    public function __construct(private ?RateLimiterFactoryInterface $limiter)
    {
    }

    /**
     * @return int|null seconds to wait, or null when this attempt is allowed
     */
    public function consume(string $userIdentifier): ?int
    {
        $limit = $this->limiter?->create($userIdentifier)->consume();
        if (null === $limit || $limit->isAccepted()) {
            return null;
        }

        return max(1, $limit->getRetryAfter()->getTimestamp() - time());
    }

    /** Before scheb looks at the code; its failure handler deals with the exception, like with a wrong code. */
    public function onLoginAttempt(TwoFactorAuthenticationEvent $event): void
    {
        $retryAfter = $this->consume($event->getToken()->getUserIdentifier());
        if (null !== $retryAfter) {
            throw new TooManyLoginAttemptsAuthenticationException((int) ceil($retryAfter / 60));
        }
    }
}
