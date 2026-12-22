<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Event;

/** At login or in TwoFactorSettings::verify(). getRemainingBackupCodeCount() says how many are left. */
final class RecoveryCodeUsedEvent extends TwoFactorEvent
{
}
