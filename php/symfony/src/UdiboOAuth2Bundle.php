<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Psr\Http\Message\ServerRequestFactoryInterface;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\{ContainerBuilder,Reference};
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Udibo\OAuth2\Bridge\HttpFoundationBridge;

/** Configure the application's PSR-17 factory, protected API and named PSR-15 handlers. */
final class UdiboOAuth2Bundle extends AbstractBundle
{
    protected string $extensionAlias = 'udibo_oauth2';

    /** Each option refers to a service ID in the application container. */
    public function configure(DefinitionConfigurator $definition): void
    {
        $children = $definition->rootNode()->children();
        $children->scalarNode('factory')->cannotBeEmpty()->defaultValue(ServerRequestFactoryInterface::class);
        $children->scalarNode('resource_server')->cannotBeEmpty();
        $children->arrayNode('handlers')->normalizeKeys(false)->useAttributeAsKey('name')->scalarPrototype()->cannotBeEmpty();
    }

    /**
     * Controllers receive fixed service references during container compilation.
     * @param array<array-key, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        /** @var array{factory:string,resource_server?:string,handlers:array<string,string>} $config */
        $container->register(HttpFoundationBridge::class)->setArguments([new Reference($config['factory'])]);
        $bridge = new Reference(HttpFoundationBridge::class);
        if (isset($config['resource_server'])) {
            $container->register(ResourceAuthenticator::class)->setArguments([new Reference($config['resource_server']),$bridge]);
        }
        foreach ($config['handlers'] as $name => $service) {
            $container->register(OAuth2Routes::controller($name), HandlerController::class)->setPublic(true)->setArguments([new Reference($service),$bridge]);
        }
    }
}
