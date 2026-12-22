<?php

declare(strict_types=1);

namespace Stijnhau\TwoFactorBundle\Tests\App;

use Doctrine\Bundle\DoctrineBundle\DoctrineBundle;
use Scheb\TwoFactorBundle\SchebTwoFactorBundle;
use Stijnhau\TwoFactorBundle\Event\RecoveryCodesRegeneratedEvent;
use Stijnhau\TwoFactorBundle\Event\RecoveryCodeUsedEvent;
use Stijnhau\TwoFactorBundle\Event\TwoFactorDisabledEvent;
use Stijnhau\TwoFactorBundle\Event\TwoFactorEnabledEvent;
use Stijnhau\TwoFactorBundle\Service\TwoFactorSettings;
use Stijnhau\TwoFactorBundle\StijnhauTwoFactorBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\RateLimiter\Storage\InMemoryStorage;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    /** 32 zero bytes. */
    public const string KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
        yield new TwigBundle();
        yield new DoctrineBundle();
        yield new SchebTwoFactorBundle();
        yield new StijnhauTwoFactorBundle();
    }

    public function getProjectDir(): string
    {
        return __DIR__;
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir().'/stijnhau_two_factor_bundle_tests/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/stijnhau_two_factor_bundle_tests/log';
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => 'test',
            'test' => true,
            'http_method_override' => false,
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
            'router' => ['utf8' => true],
            'default_locale' => 'en',
            'translator' => ['fallbacks' => ['en']],
            'rate_limiter' => ['two_factor' => [
                'policy' => 'fixed_window',
                'limit' => 5,
                'interval' => '15 minutes',
                'storage_service' => InMemoryStorage::class,
                'lock_factory' => null,
            ]],
        ]);
        $container->extension('doctrine', [
            'dbal' => ['driver' => 'pdo_sqlite', 'path' => sys_get_temp_dir().'/stijnhau_two_factor_bundle_tests/'.getmypid().'.db'],
            'orm' => [
                'naming_strategy' => 'doctrine.orm.naming_strategy.underscore',
                'mappings' => ['Test' => ['type' => 'attribute', 'is_bundle' => false, 'dir' => __DIR__, 'prefix' => __NAMESPACE__]],
            ],
        ]);
        $container->extension('security', [
            'password_hashers' => [User::class => 'plaintext'],
            'providers' => ['users' => ['entity' => ['class' => User::class, 'property' => 'email']]],
            'firewalls' => ['main' => [
                'lazy' => true,
                'provider' => 'users',
                'form_login' => ['login_path' => 'app_login', 'check_path' => 'app_login', 'default_target_path' => 'home'],
                'two_factor' => ['auth_form_path' => 'challenge', 'check_path' => 'challenge_check', 'default_target_path' => 'home', 'prepare_on_login' => true],
                'logout' => ['path' => 'app_logout'],
            ]],
        ]);
        $container->extension('twig', ['strict_variables' => false]);
        $container->extension('stijnhau_two_factor', [
            'issuer' => 'Test App',
            'encryption_key' => self::KEY,
            'limiter' => 'two_factor',
        ]);

        $services = $container->services();
        $services->set(InMemoryStorage::class);
        // Nothing here injects it, so the container would drop it.
        $services->alias('test.two_factor_settings', TwoFactorSettings::class)->public();
        $services->set(PageController::class)->autowire()->tag('controller.service_arguments');
        $log = $services->set(EventLog::class)->public();
        foreach ([TwoFactorEnabledEvent::class, TwoFactorDisabledEvent::class, RecoveryCodesRegeneratedEvent::class, RecoveryCodeUsedEvent::class] as $event) {
            $log->tag('kernel.event_listener', ['event' => $event, 'method' => '__invoke']);
        }
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        foreach (['app_login' => '/login', 'challenge' => '/2fa', 'home' => '/home'] as $name => $path) {
            $routes->add($name, $path)->controller([PageController::class, 'page'])->defaults(['page' => $name]);
        }
        $routes->add('challenge_check', '/2fa_check');
        $routes->add('app_logout', '/logout');
        $routes->add('refresh', '/refresh')->controller([PageController::class, 'changePassword'])->defaults(['refresh' => true]);
        $routes->add('relogin', '/relogin')->controller([PageController::class, 'changePassword'])->defaults(['refresh' => false]);
    }
}
