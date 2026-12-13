# Host an authorization server for your application

Run the [service account example](../../examples/app-with-own-auth/index.php)
to issue a credential and verify it at an API in the same process.
The reports client can use only the client credentials grant. The server
permits reports:read and the API requires it.

## Wire the services

Set ServerServices to the public HTTPS issuer. Pass a client registry,
token store, clock and the grants you intend to enable. Supply the PSR-17
factories to AuthorizationServer. Mount it as a PSR-15 handler and preserve
the raw query and form bytes. Return its headers, body and status unchanged.

Use the PDO schema for your database and independent handles per worker.
Keep keys and database credentials out of the application repository.
For signed tokens, configure SigningKeys and publish only public keys.
Introduce the next verification key before signing with it and retain the
previous public key while issued tokens remain valid.

## Add interactive authorization

Register the exact redirect URI. Provide AuthorizationCodeGrant with
one-time code storage, a callback to resolve the signed-in account and
a consent decision. Verify PKCE and bind sign-in to the pending request.
Require a fresh session or explicit consent when the request calls for
it. Add [account login](add-login.md) before enabling browser sign-in.

Run the [store contracts](testing.md) before deploying custom storage.

## Preview callbacks

Prefer exact callback registrations. When a preview deployment needs a
wildcard, create a PublicSuffixList and check the proposed URL with
RedirectUri::checkPattern before saving it. Reject any violation. Supply
the same list as the isPublicSuffix argument to ServerServices. The
server otherwise ignores wildcard registrations. Restrict preview hosts
to a parent domain you control and keep the registered path fixed.
