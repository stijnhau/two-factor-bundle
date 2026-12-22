<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Twig;

use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * signed_in_user(): app.user, but null until the second factor is in.
 *
 * On the challenge page app.user is already set, for someone who has only
 * proven they know the password. A layout that shows anything of the account
 * must use this instead.
 */
final class TwoFactorExtension extends AbstractExtension
{
    public function __construct(private readonly TokenStorageInterface $tokenStorage)
    {
    }

    public function getFunctions(): array
    {
        return [
            new TwigFunction('signed_in_user', $this->signedInUser(...)),
            new TwigFunction('two_factor_pending', $this->isPending(...)),
        ];
    }

    public function signedInUser(): ?UserInterface
    {
        return $this->isPending() ? null : $this->tokenStorage->getToken()?->getUser();
    }

    public function isPending(): bool
    {
        return $this->tokenStorage->getToken() instanceof TwoFactorTokenInterface;
    }
}
