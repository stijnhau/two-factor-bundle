<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Service;

use BaconQrCode\Renderer\Image\SvgImageBackEnd;
use BaconQrCode\Renderer\ImageRenderer;
use BaconQrCode\Renderer\RendererStyle\RendererStyle;
use BaconQrCode\Writer;

/**
 * What an authenticator app needs: the secret, or a QR code of the uri.
 */
final readonly class TwoFactorSetup
{
    public function __construct(
        #[\SensitiveParameter] public string $secret,
        #[\SensitiveParameter] public string $uri,
    ) {
    }

    /** An inline <svg>: no image service sees the secret. */
    public function qrCodeSvg(int $size = 240): string
    {
        $svg = new Writer(new ImageRenderer(new RendererStyle($size), new SvgImageBackEnd()))->writeString($this->uri);

        // Without the XML declaration, which doesn't belong inside HTML.
        return trim((string) preg_replace('/^<\?xml[^>]*\?>/', '', $svg));
    }
}
