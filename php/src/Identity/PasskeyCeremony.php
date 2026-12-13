<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

use Udibo\OAuth2\Secret;

/** Single-use ceremony handle and public options for the browser.
 * @template-covariant T of array<string,mixed>
 */
final readonly class PasskeyCeremony
{
    /** @param T $options */
    public function __construct(
        /** Keep this handle in the initiating session. Send only options to the browser. */
        #[\SensitiveParameter]
        public Secret $ceremonyId,
        /** JSON-compatible PublicKeyCredential options. @var T */
        public array $options,
    ) {}
}
