<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Event;

/** Not for the first codes: those come with TwoFactorEnabledEvent. */
final class RecoveryCodesRegeneratedEvent extends TwoFactorEvent
{
}
