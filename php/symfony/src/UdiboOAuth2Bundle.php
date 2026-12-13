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

    /** Configure service IDs and, on dedicated BFF kernels, the proxy mount and handler name. */
    public function configure(DefinitionConfigurator $definition): void
    {
        $children = $definition->rootNode()->children();
        $children->scalarNode('factory')->cannotBeEmpty()->defaultValue(ServerRequestFactoryInterface::class);
        $proxy = $children->arrayNode('proxy')->children();
        $proxy->scalarNode('prefix')->isRequired()->cannotBeEmpty();
        $proxy->scalarNode('handler')->isRequired()->cannotBeEmpty();
        $children->scalarNode('resource_server')->cannotBeEmpty();
        $children->arrayNode('handlers')->normalizeKeys(false)->useAttributeAsKey('name')->scalarPrototype()->cannotBeEmpty();
    }

    /**
     * Controllers receive fixed service references during container compilation.
     * @param array<array-key, mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        /** @var array{factory:string,proxy?:array{prefix:string,handler:string},resource_server?:string,handlers:array<string,string>} $config */
        $container->register(HttpFoundationBridge::class)->setArguments([new Reference($config['factory'])]);
        $bridge = new Reference(HttpFoundationBridge::class);
        if (isset($config['proxy'])) {
            $handler = $config['proxy']['handler'];
            if (!isset($config['handlers'][$handler])) {
                throw new \InvalidArgumentException('Proxy requires a configured BFF handler');
            }
            $container->register(ProxyPathListener::class)
                ->setArguments([$config['proxy']['prefix'],OAuth2Routes::controller($handler)])
                ->addTag('kernel.event_listener', ['event' => 'kernel.request','method' => '__invoke','priority' => 48]);
        }
        if (isset($config['resource_server'])) {
            $container->register(ResourceAuthenticator::class)->setArguments([new Reference($config['resource_server']),$bridge]);
        }
        foreach ($config['handlers'] as $name => $service) {
            $container->register(OAuth2Routes::controller($name), HandlerController::class)->setPublic(true)->setArguments([new Reference($service),$bridge]);
        }
    }
}
