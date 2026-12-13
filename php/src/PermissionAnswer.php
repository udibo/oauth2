<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Validation of an upstream Udibo permission answer before application use. */
final class PermissionAnswer
{
    /**
     * Return only requested decisions. Refuse incomplete answers or a resource mismatch.
     * @param list<string> $permissions
     * @return \stdClass&object{subject:string,resource:?\stdClass,results:\stdClass}
     */
    public static function validate(mixed $answer, array $permissions, ?\stdClass $resource): \stdClass
    {
        $actual = $answer instanceof \stdClass ? ($answer->resource ?? null) : null;
        if (!$answer instanceof \stdClass || !is_string($answer->subject ?? null) || $answer->subject === ''
            || !(($answer->results ?? null) instanceof \stdClass)
            || ($resource === null ? $actual !== null : (!$actual instanceof \stdClass
                || !is_string($actual->type ?? null) || !is_string($actual->id ?? null)
                || $actual->type !== $resource->type || $actual->id !== $resource->id))) {
            throw OAuth2Error::upstream(ErrorCode::ServerError);
        }
        $results = new \stdClass();
        foreach ($permissions as $permission) {
            if (!is_bool($answer->results->{$permission} ?? null)) {
                throw OAuth2Error::upstream(ErrorCode::ServerError);
            }
            $results->{$permission} = $answer->results->{$permission};
        }
        return (object) ['subject' => $answer->subject, 'resource' => $resource, 'results' => $results];
    }
}
