<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Absolute RFC 3986 URI syntax for an RFC 8707 resource. */
final class ResourceIndicator
{
    /** Validate one indicator without rewriting its spelling or port. */
    public static function valid(string $value): bool
    {
        if (preg_match('@^[a-zA-Z][a-zA-Z0-9+.-]*:(.*)$@D', $value, $parts) !== 1
            || preg_match('/%(?![0-9A-Fa-f]{2})/', $value) !== 0) {
            return false;
        }
        $tail = $parts[1];
        $chars = "a-zA-Z0-9._~!$&'()*+,;=%-";
        if (str_starts_with($tail, '//')) {
            $end = strcspn($tail, '/?', 2);
            $authority = substr($tail, 2, $end);
            $tail = substr($tail, 2 + $end);
            if (preg_match("#^(?:[:$chars]*@)?(?:[$chars]*|\\[([^\\]]+)\\])(?::[0-9]*)?$#D", $authority, $host) !== 1) {
                return false;
            }
            if (isset($host[1]) && filter_var($host[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false
                && preg_match("#^[vV][0-9A-Fa-f]+\\.[:a-zA-Z0-9._~!$&'()*+,;=-]+$#D", $host[1]) !== 1) {
                return false;
            }
        }
        return preg_match("#^[/?:@$chars]*$#D", $tail) === 1;
    }
}
