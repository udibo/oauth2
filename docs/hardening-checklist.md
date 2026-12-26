# OAuth security checklist for production

Start with the requests your API must accept and refuse. Then check the
credentials, shared state and policies behind those decisions. If Udibo
hosts sign-in, review your client, backend for frontend (BFF) and API.
Use the issuer and login sections when your app hosts those flows.

The checks apply across languages. The examples use specific ports and
the checklist uses TypeScript names for shared concepts. See the
[Rust export map](../rust/EXPORTS.md) or [choose your language](README.md#choose-your-language)
for the corresponding API.

## Check a read-only worker

Use a test API with a reports collection. Require `reports:read` for
`GET /reports` and `reports:write` for `POST /reports`. Configure
[a machine client](README.md#issue-a-token-for-a-worker) for read access
only. Make these checks on a direct bearer-token API in staging.

| Request | Expect | Verify |
| --- | --- | --- |
| GET without credentials | `401` | A Bearer challenge in `WWW-Authenticate` reaches the caller. |
| GET with an expired access token | `401` | The challenge reports `invalid_token`. |
| GET with a valid read token for this API | `200` | Only the reports allowed by the worker's record policy appear. |
| POST with that same read token | `403` | The challenge reports `insufficient_scope` and no report is created. |

Check the result at the API and through the deployed proxy. The refusal
must happen before any write. See [bearer token errors in RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)
and [the TypeScript responses](../typescript/docs/guides/protect-an-api.md#what-failures-look-like-on-the-wire).
For a browser login, separately test the
[callback and session across instances](production-deployment.md#trace-one-login-across-two-instances).

## Configuration and secrets

- [ ] Issuer, app origin, and exact callbacks are configured for this
      environment.
- [ ] Production credentials and data are separate from local and preview
      environments.
- [ ] No demo credentials, fallback secrets, or local test-provider endpoints
      remain.
- [ ] Client secrets, cookie keys, and signing keys stay on the backend and out
      of logs.

### Check the anonymous request locally

The C# and Ruby examples check the same unauthenticated request on
`GET /notes`. Each expects a `401` response and a challenge.

In C#:

```csharp
var issuer = new MemoryAuthorizationServer<IClient, IUser>(new());
var api = new ResourceServer<IClient, IUser>(issuer.Tokens);
using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.org/notes");
try
{
    await api.AuthenticateAsync(request, new() { Scope = Scope.Parse("notes:read") });
    throw new InvalidOperationException("Anonymous access unexpectedly succeeded.");
}
catch (OAuth2Exception failure)
{
    using var response = api.CreateErrorResponse(failure);
    if (response.StatusCode != System.Net.HttpStatusCode.Unauthorized ||
        !response.Headers.WwwAuthenticate.Any()) throw new InvalidOperationException();
}
```

In Ruby:

```ruby
require "udibo/oauth2"

reader = Object.new
def reader.get_token(_presented) = nil
api = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
request = Udibo::OAuth2::Request.new(method: "GET", url: "https://api.example.org/notes")
answer = api.protect(request, required_scope: Udibo::OAuth2::Scope.parse("notes:read")) do
  raise "anonymous request reached the application"
end
raise unless answer.status == 401 && answer.header("www-authenticate")
```

In C# the test issuer supplies an empty token store. Repeat this check against
your deployed ASP.NET Core policy.

Repeat the anonymous-request check through the deployed proxy to confirm
it preserves the authentication challenge.

## Browser, BFF, and API

- [ ] HTTPS cookie and CSRF defaults are enabled; custom browser requests send
      the CSRF header.
- [ ] The BFF's `sessionStore` and `authRequestStorage` work on every instance
      that serves the app: encrypted-cookie stores with secrets every instance
      shares, a separate one per store instance and per app, or stores over
      shared storage.
      `MemorySessionStore` and `MemoryAuthRequestStorageFactory` appear only in
      single-process, test and local configurations. If sign-out must revoke a
      stolen session cookie, use a shared `SessionStore`:
      `EncryptedCookieSessionStore` keeps a copied cookie valid until its
      `maxAgeMs`. See
      [choosing the BFF's stores](production-deployment.md#choosing-the-bffs-stores).
- [ ] No encrypted-cookie store shares its `secret` with another app or
      deployment, and `EncryptedCookieSessionStore` and
      `EncryptedCookieAuthRequestStorage` set `keyContext` to a value unique
      to the app, such as its client id or origin, so a cookie sealed by
      another app does not open. See
      [choosing the BFF's stores](production-deployment.md#choosing-the-bffs-stores).
- [ ] Login state and PKCE verifier survive callbacks to a different app
      instance.
- [ ] A server-side `DirectClient` that signs users in or runs the device flow
      has an `authRequestStorage` (on the client or passed per call) and a
      `refreshTokenStorage` that every instance can read and that outlives a
      restart. `MemoryAuthRequestStorage` and `MemoryRefreshTokenStorage`
      appear only in single-process, test and local configurations. See
      [DirectClient storage outside a browser](known-limitations.md#directclient-storage-outside-a-browser).
- [ ] Pending sign-ins are bounded. A multi-instance or internet-facing BFF
      uses `EncryptedCookieAuthRequestStorage`, or shared storage with its own
      cap. The login route has a rate limit, and `maxReturnToLength` (default
      2048) suits your return paths. See
      [pending sign-in limits](known-limitations.md#pending-sign-in-limits).
- [ ] Behind a TLS-terminating proxy, the app origin comes from configuration
      (`redirectUri` or `resolveOrigin`), and SSO logout sends the registered
      `https` post-logout redirect URI.
- [ ] Sessions expire consistently and stateful updates reject revoked or
      missing sessions.
- [ ] Local logout, upstream revocation, and optional SSO logout have each been
      tested.
- [ ] Session listings expose non-secret row IDs, never cookie credentials or
      token material.
- [ ] The API validates issuer, token type, applicable audience, and required
      scopes.
- [ ] Record-level authorization runs on the server, independently of frontend
      rendering guards.
- [ ] The app handles invalid tokens separately from issuer outages.
- [ ] Any proxy has a fixed trusted target; trusted-forwarded-header policy
      matches deployment.
- [ ] Every route that reads its own body has a request-size limit in the
      framework or reverse proxy, mounted ahead of the resource server's
      protect middleware. The package caps only its own reads:
      `maxTokenBodyBytes` for the form-body `access_token` search and
      `maxBodyBytes` for the identity routes.

## If your app hosts an authorization server

- [ ] PKCE, state, and confidential-client authentication are enabled.
- [ ] Registered callbacks and allowed grants are restricted to the app's actual
      clients.
- [ ] Codes and refresh-token rotation claims are consumed atomically.
- [ ] The token store implements `rotate`, claiming a refresh token and saving
      its successor in one step that `revokeFamily` cannot interleave with, and
      passes `runTokenRotationContractTests` with its barrier wired.
- [ ] The token store implements `exchangeCode`, claiming a code and saving
      its token in one step, and passes `runCodeExchangeContractTests` with its
      barrier wired; its `revokeCode` revokes nothing for a client other than
      the code's own, or for a `codeVerifierHash` other than the one saved
      with the code's tokens.
- [ ] `getRevokedRefreshToken` returns every tombstone; a replay grace comes
      from `replayGraceSeconds`, judged on the store's clock by
      `isWithinReplayGrace` when the store stamps `rotatedAt` itself, not
      from hiding recent tombstones.
- [ ] Client-credentials tokens represent the client or its service account, not
      its human owner.
- [ ] Consent and scope policy match the clients you allow.
- [ ] `maxBodyBytes` stays at its 64 KiB default unless your clients send larger
      token, revocation, introspection or end-session bodies.
- [ ] Persisted signing keys survive deployment; rotation and JWT revocation
      limits are understood.
- [ ] The deprecated password grant is not enabled for new integrations.

## If your app hosts login

- [ ] A device-flow token store implements `exchangeDeviceCode` and passes
      `runDeviceCodeExchangeContractTests` with its barrier wired, and the
      device store's `approve` and `deny` change only a pending, unexpired
      record, passing `runDeviceAuthorizationServiceContractTests`.
- [ ] The full password credential, including `params`, is persisted.
- [ ] Automatic rehash/import uses atomic `replaceCredential`; a failed
      comparison writes nothing, and the sign-in proceeds only if the password
      re-verifies against the credential now stored.
- [ ] Rate limiting and lockout are explicitly configured and enforced. An
      identity service built without a sign-in rate limiter and a lockout puts
      no limit on password guesses.
- [ ] `DefaultRateLimiter` and `DefaultAccountLockout` use a `RateLimitStore` and a
      `LockoutStore` that every instance shares, with an atomic `increment`
      and a conditional `lock`.
      `MemoryRateLimitStore` and `MemoryLockoutStore` appear only in
      single-process, test and local configurations. See
      [rate limit and lockout storage](known-limitations.md#rate-limit-and-lockout-storage-across-instances).
- [ ] Password reset, sign-in link and sign-in code hooks return promptly
      after a bounded handoff to a protected queue. A worker sends the mail
      and handles retries. Drop expired jobs and keep codes and links out
      of logs. Alert on enqueue failures and delivery failures separately.
- [ ] In a staging test, pause the mail worker. A reset request for a test
      account still returns the usual response while the job waits. Resume
      the worker and confirm the message arrives before its expiry.
- [ ] Email requests and OTP/MFA attempts are throttled; concurrent resend
      policy is explicit.
- [ ] OTP consumption and recovery-code consumption permit one successful
      caller.
- [ ] Password reset invalidates sessions; sign-in-link/OTP cleanup failures
      are monitored.
- [ ] Email verification is conditional on the current address matching the
      address proved.
- [ ] Email verification passes the signed-in user's id from your session to
      `verifyEmail`, so a link verifies only from its own account's session.
- [ ] MFA enrollment, disable, recovery, and verification routes authenticate
      and authorize the user.
- [ ] A completed first factor creates pending MFA state, not a full application
      session.
- [ ] External identities are keyed by trusted provider and subject; linking
      requires account proof.
- [ ] Apple callbacks accept form POSTs and use the required Secure,
      SameSite=None transient cookie.

Check that the next attempt is refused after exhausting a test budget.
Repeat the check across workers with a shared PdoWindowStore before rollout.

In PHP:

```php
<?php
use Udibo\OAuth2\Identity\DefaultRateLimiter;
use Udibo\OAuth2\Store\MemoryRateLimitStore;

$budget = new DefaultRateLimiter(new MemoryRateLimitStore(), limit: 10);
for ($i = 0; $i < 10; ++$i) {
    assert($budget->check('test-account')->allowed);
}
assert(!$budget->check('test-account')->allowed);
```

## Verification and maintenance

- [ ] Contract suites pass against the actual persistent adapters.
- [ ] Tests cover concurrent redemption, callback mismatch, expired/revoked
      sessions, and insufficient scope.
- [ ] Backups, retention, and recovery are exercised without restoring revoked
      access unintentionally.
- [ ] Audit records omit credentials; delivery and persistence failures are
      observable.
- [ ] The [known limitations](known-limitations.md) have been reviewed for
      enabled features.
