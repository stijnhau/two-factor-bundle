<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Exception;

enum TwoFactorError: string
{
    case AlreadyEnabled = 'Two-factor authentication is already enabled.';
    case NotEnabled = 'Two-factor authentication isn\'t enabled.';
    case SetupExpired = 'Your setup code expired - scan the QR code again.';
    case InvalidCode = 'That code didn\'t match. Try again.';
    case TooManyAttempts = 'Too many wrong codes. Please wait a while before trying again.';
}
