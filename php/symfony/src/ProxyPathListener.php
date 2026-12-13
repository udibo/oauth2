<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Symfony;

use Symfony\Component\HttpKernel\Event\RequestEvent;
use Udibo\OAuth2\Bff\ProxyTarget;

/** @internal Select the BFF controller for malformed paths before the Symfony router decodes them. */
final readonly class ProxyPathListener
{
    /** Use the same exact mount as the BFF proxy. */
    public function __construct(
        private string $prefix,
        private string $controller,
    ) {
        if (!str_starts_with($prefix, '/') || str_starts_with($prefix, '//') || str_ends_with($prefix, '/') || strpbrk($prefix, "?#\\") !== false) {
            throw new \InvalidArgumentException('Expected a proxy mount path');
        }
        ProxyTarget::checkPath($prefix);
    }

    /** Leave the firewall and BFF response checks in their normal order. */
    public function __invoke(#[\SensitiveParameter] RequestEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || $request->attributes->has('_controller')) {
            return;
        }
        $path = $request->getBaseUrl() . $request->getPathInfo();
        if ($path !== $this->prefix && !str_starts_with($path, $this->prefix . '/')) {
            return;
        }
        try {
            ProxyTarget::checkPath($path);
        } catch (\InvalidArgumentException) {
            $request->attributes->set('_controller', $this->controller);
        }
    }
}
