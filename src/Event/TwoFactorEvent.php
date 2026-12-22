<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Event;

use Stijnhau\TwoFactorBundle\Model\TwoFactorUserInterface;

/**
 * Dispatched after the change is saved: the place to alert the account's
 * owner by email.
 */
abstract class TwoFactorEvent
{
    public function __construct(public readonly TwoFactorUserInterface $user)
    {
    }
}
