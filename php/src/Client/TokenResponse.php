<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

use Udibo\OAuth2\Secret;

/** @internal Validate the wire shape before using any token response fields. */
final class TokenResponse
{
    /** Return the optional lifetime after checking the entire object. */
    public static function validate(#[\SensitiveParameter] \stdClass $data): ?int
    {
        foreach (['access_token','refresh_token','id_token'] as $name) {
            if ($name !== 'access_token' && !property_exists($data, $name)) {
                continue;
            }
            $value = $data->$name ?? null;
            if (!is_string($value) || $value === '' || $value === Secret::PLACEHOLDER) {
                throw new \UnexpectedValueException('Invalid token response field');
            }
        }
        if (property_exists($data, 'scope') && !is_string($data->scope)) {
            throw new \UnexpectedValueException('Invalid token scope');
        }
        if (!property_exists($data, 'expires_in')) {
            return null;
        }
        $seconds = $data->expires_in;
        if ((!is_int($seconds) && !is_float($seconds)) || $seconds < 0 || $seconds > 9007199254740991 || (float) (int) $seconds !== (float) $seconds) {
            throw new \UnexpectedValueException('Invalid token lifetime');
        }
        return (int) $seconds;
    }
}
