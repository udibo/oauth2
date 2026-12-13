<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Bridge;

use Symfony\Component\HttpFoundation\ResponseHeaderBag;

/** @internal Keep explicit OAuth no-store directives without adding private. */
final class OAuthHeaders extends ResponseHeaderBag
{
    protected function computeCacheControlValue(): string
    {
        if (isset($this->cacheControl['no-store'])) {
            return $this->getCacheControlHeader();
        }
        return parent::computeCacheControlValue();
    }
}
