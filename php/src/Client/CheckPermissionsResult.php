<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Client;

/** A permission answer bound to the subject and requested resource. */
final readonly class CheckPermissionsResult
{
    private \stdClass $answers;

    /** @internal Construct from the validated subset of the upstream answer. */
    public function __construct(
        /** Subject identified by the access token. */
        public string $subject,
        /** Requested resource, or null for the endpoint's default scope. */
        public ?CheckResource $resource,
        \stdClass $results,
    ) {
        $this->answers = clone $results;
    }

    /** Only an explicit positive decision grants access. */
    public function allowed(string $permission): bool
    {
        return ($this->answers->{$permission} ?? null) === true;
    }

    /** Return a copy of requested decisions, preserving numeric permission names. */
    public function results(): \stdClass
    {
        return clone $this->answers;
    }
}
