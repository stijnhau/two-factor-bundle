<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests\App;

use Doctrine\ORM\Mapping as ORM;
use Stijnhau\TwoFactorBundle\Model\TwoFactorTrait;
use Stijnhau\TwoFactorBundle\Model\TwoFactorUserInterface;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;

#[ORM\Entity]
#[ORM\Table(name: 'app_user')]
class User implements TwoFactorUserInterface, PasswordAuthenticatedUserInterface
{
    use TwoFactorTrait;

    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    public ?int $id = null;

    public function __construct(
        #[ORM\Column]
        public string $email,
        #[ORM\Column]
        public string $password = 'secret',
    ) {
    }

    public function getUserIdentifier(): string
    {
        return $this->email;
    }

    public function getPassword(): string
    {
        return $this->password;
    }

    public function getRoles(): array
    {
        return ['ROLE_USER'];
    }
}
