<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Command;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand('stijnhau:two-factor:generate-key', 'Prints a fresh key for encrypting the authenticator secrets')]
final class GenerateKeyCommand extends Command
{
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $output->writeln('TOTP_ENCRYPTION_KEY='.base64_encode(sodium_crypto_secretbox_keygen()));

        return Command::SUCCESS;
    }
}
