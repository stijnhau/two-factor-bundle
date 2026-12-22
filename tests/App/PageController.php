<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests\App;

use Doctrine\ORM\EntityManagerInterface;
use Stijnhau\TwoFactorBundle\Security\LoginRefresher;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\HttpFoundation\Response;
use Twig\Environment;

final readonly class PageController
{
    public function __construct(
        private Environment $twig,
        private Security $security,
        private LoginRefresher $refresher,
        private EntityManagerInterface $entityManager,
    ) {
    }

    /** The layout every page has, the challenge included. */
    public function page(string $page): Response
    {
        return new Response($this->twig->createTemplate(
            '{{ page }}|app.user={{ app.user.userIdentifier ?? "none" }}|signed_in_user={{ signed_in_user().userIdentifier ?? "none" }}|pending={{ two_factor_pending() ? "yes" : "no" }}',
        )->render(['page' => $page]));
    }

    public function changePassword(bool $refresh): Response
    {
        $user = $this->security->getUser();
        \assert($user instanceof User);
        $user->password = 'changed';
        $this->entityManager->flush();
        $refresh ? $this->refresher->refresh($user, 'form_login', 'main') : $this->security->login($user, 'form_login', 'main');

        return new Response('changed');
    }
}
