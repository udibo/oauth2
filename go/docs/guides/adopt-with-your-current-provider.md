# Adopt the module with your current provider

You can move a Go application onto this module without changing where its users sign in. Replace the OAuth library it uses today, and leave the issuer, the users and the client registrations as they are. Changing the authorization server then becomes a second, separate change.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

| Phase | Change | Verify before continuing |
| --- | --- | --- |
| A | Replace the OAuth client library. | The existing issuer still handles sign-in and the API accepts the expected access tokens. |
| B | Register the app at the new issuer. | Callbacks, scopes, token validation and account mapping work with the new registration. |

If your Go client already reads its issuer and registration from settings,
you may be able to reuse the sign-in code with a compatible provider.
Check that the API accepts tokens from the new issuer for its own
audience and rejects tokens for other APIs. A local JWT reader alone
cannot validate an opaque token. [Try both token formats](#verify-jwt-and-opaque-bearer-tokens-together)
before deciding which reader to deploy.

When [moving to another authorization server](../../../typescript/docs/guides/migrate-passwords.md#move-to-another-authorization-server),
plan how to map accounts, end old sessions and handle outstanding refresh
tokens. Changing the issuer setting does none of those things. Your app
may need changes, and users may need to sign in again.

## Before you change code

Write down what the current integration does, from its configuration and from a signed-in session:

| Area | What to record |
| --- | --- |
| Issuer | The `issuer` in the provider's discovery document, character for character |
| Client | Its ID, whether it has a secret, its registered callback and logout URLs |
| Request | Scopes, and any parameter the provider needs beyond the standard ones, such as an API `audience` |
| Tokens | Where they are held, whether a refresh token is issued |
| API | What it checks on an access token: signature, issuer, audience, scopes |
| Existing users | Which sessions and refresh tokens are outstanding, and how long they last |

Add tests for that behavior before the change and keep them passing through it. `DirectClient` refuses a discovery document whose `issuer` differs from the one you configured, ignoring only a trailing slash. `JWKSTokenReader` compares a token's `iss` with its issuer exactly, so a trailing slash that the provider includes matters to an API.

## An app that uses `golang.org/x/oauth2` or an OpenID Connect package

Replace the client with `oauth2.DirectClient`, configured with the same issuer, client ID, secret and callback. It discovers the endpoints, sends PKCE and `state`, checks the `iss` in the callback, verifies the ID token with `VerifyIDToken`, and refreshes tokens with `Refresh` or `DoResourceWithRefresh`. Pass any provider-specific parameter, such as an `audience`, to `AuthorizeWithParams`. It verifies the signature of every ID token a token response carries before returning it. A client that sets `AuthorizationEndpoint` or `DeviceAuthorizationEndpoint` instead of discovering them must also set `Issuer` and `IDTokenKeys` to the issuer's JWKS URL.

A browser app with a Go backend should hold its tokens on the server: put the [BFF](add-sign-in.md) in front of it. That can come after phase A.

Check these against the old code:

- **Secrets are `oauth2.Secret` values.** Client secrets and tokens print as a placeholder. Call `Expose` only where the protocol needs the real value.
- **Private networks are allowed unless you refuse them.** Set `DisallowPrivateNetwork` on `DirectClientOptions` for an issuer on the public Internet, so a discovery document cannot point the client at an internal address.
- **An expired access token with no refresh token needs a new sign-in.**

## An authorization server built on another library

When your app is its own authorization server built on another library, phase A replaces the library and keeps your users, clients, login page and database. The library's endpoints become the `AuthorizationServer` handler, as [Host an authorization server](host-an-authorization-server.md) shows. Its storage becomes separate interfaces over the same tables, set on `ServerServices`:

| What the old library stores | Interface |
| --- | --- |
| Clients and their secrets | `ServerClients` (`LookupClient`, `VerifyClientSecret`) |
| Authorization codes | `AuthorizationCodeStore` (`SaveAuthorizationCode`, `GetAuthorizationCode`, `ConsumeAuthorizationCode`) |
| Access and refresh tokens | `TokenStore` (`Save`, `GetRefreshToken`, `Revoke`, `RevokeFamily`, `RevokeByUser`) |
| Code redemption | `AuthorizationCodeTokenStore` (`ExchangeCode`, and `RevokeCode` for a code presented twice) |
| Refresh | `RefreshTokenStore` (`Rotate`) |
| Scope decisions and lifetimes | `TokenPolicy` (`AcceptedScope` and the expiry methods) |

`ExchangeCode` and `Rotate` each make a code exchange or a refresh one atomic step: the claim of the old code or token and the save of the new one succeed or fail together. Run each implementation through its suite in `contracttest`, such as `contracttest.CodeExchange` and `contracttest.RefreshRotation`, before relying on it ([Test your integration](testing.md)). The suites cover what hand-written stores most often get wrong, such as two requests redeeming one code.

Plan the cutover as its own step, since clients that work today may need to change first:

- **PKCE, `state` and grants.** The code grant requires an S256 `code_challenge` by default. With `AuthorizationCodeGrant.PKCEOptional`, only confidential clients can omit the challenge. They must request and receive the `openid` scope, send a fresh `nonce` at authorization, authenticate at exchange and verify that nonce in the signed ID token before using any token. The authorization endpoint refuses a request without `state` and accepts only `response_type=code`, so an implicit-flow client is refused. The password grant (`PasswordGrant`) is not recommended and is removed in OAuth 2.1. Keep it only while you move clients off it.
- **Stored secrets and tokens.** If the new stores keep digests where the old ones kept plain values, migrate the rows in one transaction. Treat backups from before the cutover as live credentials until their tokens expire.
- **Users' passwords.** Keep their hashes and upgrade them at sign-in, as [Migrate passwords](migrate-passwords.md) shows.
- **Rollback.** Keep the previous deployment and a backup until the new one has run through a full refresh-token lifetime.

## An API that checks access tokens

An API does not have to move in phase A. If it checks the provider's tokens with other middleware, it can keep doing so while the client changes.

To move it, use a resource server with a token reader, as [Protect an API](protect-an-api.md) describes. `JWKSTokenReader` checks JWT access tokens against the issuer's published keys and by default accepts the RFC 9068 profile: a `typ` of `at+jwt`, and `client_id`, `jti` and `sub` claims. `JWKSOptions.Types` widens the accepted types for an issuer that sends another. If you widen them, give the API an audience that is not a client ID, since an ID token's `aud` is one. For opaque tokens, use `IntrospectionTokenReader`, or your own `TokenReader` over the token table.

### Verify JWT and opaque bearer tokens together

When one issuer sends both formats to a Go API, give each reader the same
trusted issuer and API audience. A worker can present either format in
the `Authorization: Bearer` header. Its token still needs the scope for
the requested route.

The [Go example](../combined_example_test.go) uses an in-memory issuer.
Run it from the repository's `go/` directory with Go 1.26 or later.

```sh
go test ./docs -run '^Example_combinedReaders$' -count=1 -v
```

The test generates and stores four access tokens for a worker with
`reports.read`. It sends each one to `GET /reports` and checks the HTTP
status and the running count of `POST /introspect` requests.

| Token | Audience | Status | Introspection requests so far |
| --- | --- | --- | --- |
| Signed JWT | Reports | 200 | 0 |
| Signed JWT | Billing | 401 | 0 |
| Opaque | Reports | 200 | 1 |
| Opaque | Billing | 401 | 2 |

The second row checks an important boundary. The combined reader uses
the unverified `typ` header to select local JWT verification for
`at+jwt`. A valid signature on a token for Billing still leaves the
Reports API with the wrong audience. The API refuses that request
without trying introspection. Fetching public signing keys is a separate
request and doesn't count toward the total.

Here is the reader from the test. The API's `DirectClient` authenticates
to the issuer for introspection. The worker has its own registration.
The model lookup resolves the verified client ID.

Use `mixedTokenReader` with the imports and helpers in [`docs/combined_example_test.go`](../../docs/combined_example_test.go).

<!-- example: docs/combined_example_test.go/mixedTokenReader -->
```go
func mixedTokenReader(issuer, audience string, httpClient *http.Client, api *oauth2.DirectClient, lookup oauth2.ModelLookup) (oauth2.TokenReader, error) {
	jwt, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: audience, Lookup: lookup, Algorithms: []string{"ES256"},
		HTTPClient: httpClient, Clock: time.Now,
	})
	if err != nil {
		return nil, err
	}
	remote := &oauth2.IntrospectionTokenReader{
		Issuer: issuer, Audience: audience, Client: api, Lookup: lookup,
	}
	return oauth2.NewCombinedTokenReader(oauth2.CombinedTokenReaderOptions{
		JWT: jwt, Introspection: remote,
	})
}
```

Pass the reader to `ResourceContext.Tokens` and require `reports.read`
on the [resource handler](protect-an-api.md#protect-a-route). A successful
request in this example identifies the worker and has no signed-in user.
For the grant that a worker uses to obtain a token, see
[client credentials in Go](testing.md#test-a-go-client-credentials-request).

Before using both paths with your provider, confirm its JWT access token
type and signing algorithm. The example expects ES256. Give only authorized
clients access to introspection and check that an active response includes
the issuer and audience. With the settings above, a missing `iss` or
`aud` fails verification.

## Verify phase A

Phase A is done when, against the current provider and with nothing changed there:

1. A signed-out visitor reaches the provider's sign-in page from a protected page and returns signed in to the page they asked for.
2. The sign-in request carries what the old one did: the same client ID, callback, scopes and provider-specific parameters, plus PKCE and `state`.
3. A user signed in before the deployment can still use the app, or signs in again in the way you planned and announced.
4. The API accepts a token the new client obtained, and still refuses a missing, altered or wrong-audience token.
5. Logging out ends the app's session and, where the provider advertises an `end_session_endpoint`, the provider's.
6. The previous deployment can be restored without touching the provider.

Run the same checks in CI without the provider's credentials by pointing the app at a [local identity provider](run-a-local-identity-provider.md).
