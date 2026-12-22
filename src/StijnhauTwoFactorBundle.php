<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle;

use Scheb\TwoFactorBundle\Security\TwoFactor\Event\TwoFactorAuthenticationEvents;
use Stijnhau\TwoFactorBundle\Command\GenerateKeyCommand;
use Stijnhau\TwoFactorBundle\Doctrine\EncryptedTotpSecretType;
use Stijnhau\TwoFactorBundle\Security\AttemptLimiter;
use Stijnhau\TwoFactorBundle\Security\LoginRefresher;
use Stijnhau\TwoFactorBundle\Security\RecoveryCodeManager;
use Stijnhau\TwoFactorBundle\Service\TwoFactorSettings;
use Stijnhau\TwoFactorBundle\Twig\TwoFactorExtension;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

use function Symfony\Component\DependencyInjection\Loader\Configurator\service;

/**
 * stijnhau_two_factor:
 *     issuer: My App                   # what an authenticator app shows
 *     encryption_key: '%env(TOTP_ENCRYPTION_KEY)%'
 *     limiter: ~                       # a framework.rate_limiter name: codes tried per account
 *     leeway: 10                       # seconds a code is still (or already) good for; under 30
 *
 * Configures scheb_two_factor (authenticator codes, recovery codes); the
 * app adds two_factor: to its firewall.
 */
final class StijnhauTwoFactorBundle extends AbstractBundle
{
    protected string $extensionAlias = 'stijnhau_two_factor';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('issuer')->isRequired()->cannotBeEmpty()->end()
                ->scalarNode('encryption_key')->defaultValue('%env(TOTP_ENCRYPTION_KEY)%')->end()
                ->scalarNode('limiter')->defaultNull()->end()
                ->integerNode('leeway')->defaultValue(10)->min(0)->max(29)->end()
            ->end();
    }

    public function prependExtension(ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $config = array_merge(...$builder->getExtensionConfig($this->extensionAlias) ?: [[]]);

        $builder->prependExtensionConfig('scheb_two_factor', [
            'totp' => [
                'enabled' => true,
                'issuer' => $config['issuer'] ?? null,
                'leeway' => $config['leeway'] ?? 10,
            ],
            'backup_codes' => ['enabled' => true, 'manager' => RecoveryCodeManager::class],
            'two_factor_condition' => LoginRefresher::class,
        ]);
        $builder->prependExtensionConfig('doctrine', [
            'dbal' => ['types' => [EncryptedTotpSecretType::NAME => EncryptedTotpSecretType::class]],
        ]);
    }

    /**
     * @param array<string, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $container->parameters()->set('stijnhau_two_factor.encryption_key', $config['encryption_key']);

        $services = $container->services()->defaults()->private();

        $services->set(AttemptLimiter::class)
            ->args([null === $config['limiter'] ? null : service('limiter.'.$config['limiter'])])
            ->tag('kernel.event_listener', ['event' => TwoFactorAuthenticationEvents::ATTEMPT, 'method' => 'onLoginAttempt']);

        $services->set(RecoveryCodeManager::class)
            ->args([service('doctrine.orm.entity_manager'), service('event_dispatcher')]);

        $services->set(LoginRefresher::class)
            ->args([service('security.helper'), service('security.token_storage')]);

        $services->set(TwoFactorSettings::class)
            ->args([
                service('scheb_two_factor.security.totp_authenticator'),
                service('doctrine.orm.entity_manager'),
                service('event_dispatcher'),
                service(RecoveryCodeManager::class),
                service(AttemptLimiter::class),
                '%stijnhau_two_factor.encryption_key%',
            ]);

        $services->set(TwoFactorExtension::class)
            ->args([service('security.token_storage')])
            ->tag('twig.extension');

        $services->set(GenerateKeyCommand::class)->tag('console.command');
    }

    public function boot(): void
    {
        $container = $this->container;
        // Read when a secret is, so an app without the key still boots.
        EncryptedTotpSecretType::useKey(static fn (): string => (string) $container?->getParameter('stijnhau_two_factor.encryption_key'));
    }
}
