<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Resource;

use Psr\Http\Message\ServerRequestInterface;
use Udibo\OAuth2\{ErrorCode,OAuth2Error};

/** @internal Compare PSR-7 authorities before resolving any credentials. */
trait RequestAuthority
{
    /** Refuse a host spelled with a trailing dot, whether the URI or the Host header names it. */
    private function checkHostSpelling(#[\SensitiveParameter] ServerRequestInterface $request): void
    {
        foreach ([$request->getUri()->getHost(), $request->getHeaderLine('Host')] as $host) {
            if (preg_match('/(?:\.|%2e)(?=[:,\s]|$)/i', $host) === 1) {
                throw new OAuth2Error(ErrorCode::InvalidRequest);
            }
        }
    }

    private function checkAuthority(#[\SensitiveParameter] ServerRequestInterface $request): void
    {
        $this->checkHostSpelling($request);
        $uri = $request->getUri();
        $host = strtolower($uri->getHost());
        $header = strtolower($request->getHeaderLine('Host'));
        $target = $request->getRequestTarget();
        $absolute = !str_starts_with($target, '/') && $target !== '*';
        if ($uri->getUserInfo() !== '' || ($absolute && !$request->hasHeader('Host'))) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        $authority = $host . ($uri->getPort() === null ? '' : ':' . $uri->getPort());
        $allowed = [$authority];
        if ($uri->getPort() === null && in_array($uri->getScheme(), ['https','http'], true)) {
            $allowed[] = $authority . ($uri->getScheme() === 'https' ? ':443' : ':80');
        }
        if ($request->hasHeader('Host') && ($header === '' || ($host !== '' && !in_array($header, $allowed, true)))) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
        if ($absolute && ($host === '' || preg_match('~^https?://([^/?#]+)(?:[/?]|$)~iD', $target, $parts) !== 1 || !in_array(strtolower($parts[1]), $allowed, true))) {
            throw new OAuth2Error(ErrorCode::InvalidRequest);
        }
    }
}
