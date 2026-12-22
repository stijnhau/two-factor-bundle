<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Exception;

use Symfony\Contracts\Translation\TranslatableInterface;
use Symfony\Contracts\Translation\TranslatorInterface;

/**
 * A step the user got wrong. The message is English and fit to show;
 * trans() gives it in the user's language (en, nl, fr), and an app with its
 * own wording switches on $reason.
 */
final class TwoFactorException extends \RuntimeException implements TranslatableInterface
{
    /**
     * @param int|null $retryAfter seconds, for TwoFactorError::TooManyAttempts
     */
    public function __construct(
        public readonly TwoFactorError $reason,
        public readonly ?int $retryAfter = null,
    ) {
        parent::__construct($reason->value);
    }

    public function trans(TranslatorInterface $translator, ?string $locale = null): string
    {
        return $translator->trans($this->reason->value, [], 'StijnhauTwoFactorBundle', $locale);
    }
}
