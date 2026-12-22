<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests\App;

use Stijnhau\TwoFactorBundle\Event\TwoFactorEvent;

final class EventLog
{
    /** @var list<string> */
    public array $events = [];

    public function __invoke(TwoFactorEvent $event): void
    {
        $this->events[] = new \ReflectionClass($event)->getShortName();
    }
}
