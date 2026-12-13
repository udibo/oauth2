# Add sign-in to a PHP application

For a server-rendered application, use DirectClient. The [complete flow](../../examples/testing.php)
starts authorization, obtains consent from a private test issuer and
exchanges the returned code. In production, use the registered HTTPS
issuer, a PSR-18 transport with redirects disabled, and a PSR-20 clock.

1. Register one exact callback URL. Supply the client ID and wrap a
   confidential client's secret in Secret.
2. Bind pending state to the browser. Use a shared encrypted store when
   requests cross workers. Keep its encryption key outside the database.
3. Call login with only the scopes required. Send the returned URL to
   that browser in a redirect. Exclude the Location header from logs.
4. At the callback, construct the URL from the configured public origin and
   original request target. Preserve repeated fields. Pass it to callback
   once. Establish a new session after verification succeeds.
5. Persist replacement tokens atomically after a refresh. Remove the local
   session on logout. Never put a refresh token in browser storage.

## Browser applications

Use a [backend for frontend](../../examples/bff.php) to keep OAuth tokens
on the server. Mount its PSR-15 handler under the application origin.
Share the cookie key, pending requests and sessions across workers. Send
the configured CSRF header on every proxied request, including GET. Set
explicit upstream destinations and keep proxy responses private.

Use [Udibo](use-udibo.md) for hosted sign-in or
[run a local issuer](run-a-local-identity-provider.md) for development.

## Store credentials

Keep a MemoryTokenStorage instance private to one login session. For
persistent storage, turn the complete result into a StoredTokenBundle
using fromBundle. Encrypt its document with a key held outside the store.
On read, authenticate and decrypt the document, wrap the plaintext in
Secret, then call restore on the StoredTokenBundle. Default JSON encoding
redacts credentials and cannot persist a usable session.

Keep each token set scoped to its owner. If your application separates
the refresh credential, coordinate replacement in the same transaction.
On logout clear every copy and invalidate the browser session.
