# Adopt the library with your current provider

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

You can move a Java application onto these artifacts without changing where
its users sign in. Replace the OAuth library it uses today, and leave the
issuer, the users and the client registrations as they are. Changing the
authorization server then becomes a second, separate change.

| Phase | Change | Verify before continuing |
| --- | --- | --- |
| A | Replace the OAuth client library. | The existing issuer still handles sign-in and the API accepts the expected access tokens. |
| B | Register the app at the new issuer. | Callbacks, scopes, token validation and account mapping work with the new registration. |

If the client reads its issuer and registration from settings, a compatible
provider may work with the existing sign-in code. Check the API separately.
Verify that the API checks the new issuer and rejects tokens for a
different audience even when sign-in succeeds. [Test the audience and scope in Spring Boot](protect-an-api.md#test-jwt-audience-and-scope-in-spring-boot)
before deciding whether the API needs changes.

When [moving to another authorization server](../../../typescript/docs/guides/migrate-passwords.md#move-to-another-authorization-server),
plan how to map accounts, end old sessions and handle outstanding refresh
tokens. Changing the issuer setting does none of those things. Your app
may need changes, and users may need to sign in again.

## Before you change code

Write down what the current integration does, from its configuration and from
a signed-in session:

| Area           | What to record                                                                                   |
| -------------- | ------------------------------------------------------------------------------------------------ |
| Issuer         | The `issuer` in the provider's discovery document, character for character                       |
| Client         | Its ID, whether it has a secret, its registered callback and logout URLs                         |
| Request        | Scopes, and any parameter the provider needs beyond the standard ones, such as an API `audience` |
| Tokens         | Where they are held, whether a refresh token is issued                                           |
| API            | What it checks on an access token: signature, issuer, audience, scopes                           |
| Existing users | Which sessions and refresh tokens are outstanding, and how long they last                        |

Add tests for that behavior before the change and keep them passing through
it. `DirectClient` refuses a discovery document whose `issuer` differs from
the one you configured, ignoring only a trailing slash, and
`JwksTokenReader` compares a token's `iss` with its issuer exactly, so a
trailing slash the provider includes matters to an API.

## An app that uses Spring Security's OAuth2 client, Nimbus or ScribeJava

Before testing `DirectClient` with an existing registration, check the
callback URL, client authentication method and PKCE requirements.
If you also try the [servlet backend](add-sign-in.md), give `BffServlet`
a distinct callback. Make sure only one handler receives each redirect.

In a Spring application, check which `SecurityFilterChain` matches each
login, callback and API route. If you declare a chain for browser
sign-in, the resource server starter skips its default chain. Add the
resource server to the chain that handles your API routes.

Check these against the old code:

- **The ID token is verified.** `DirectClient` and the BFF check the
  signature of every `id_token` they receive against the provider's JWKS,
  then its issuer, audience and expiry. With an issuer the JWKS comes from
  discovery; with explicit endpoints, set `endpoint("jwks_uri", ...)` and
  `issuer(...)` on the builder. Check a token that reached you any other way
  with `DirectClient.verifyIdToken`.
- **Private networks are refused.** `DirectClient` will not call a private
  address unless built with `allowPrivateNetwork(true)`, which a provider on
  your own network needs, and calls plain `http` only to a literal loopback
  address with `allowLoopbackHttp(true)`.
- **Provider sign-out and token revocation are separate.** Dex 2.46.1
  with sessions enabled advertises `end_session_endpoint` but no
  `revocation_endpoint`. Use `DirectClient.endSessionUrl` with the ID token
  hint and the registered return URL for provider sign-out. When a session
  holds a refresh token, `ClientSession.logout()` clears the local credential
  and logs a warning if the provider omits the revocation endpoint. Treat
  the refresh token as potentially live. A failed request to a configured
  endpoint still raises `UpstreamOAuth2Exception`.
- **An expired access token with no refresh token needs a new sign-in.**

## Keep the existing login while testing the API

Use the [local Spring Boot test](protect-an-api.md#test-jwt-audience-and-scope-in-spring-boot)
to see when a client should receive a bearer challenge and when a
browser should receive a login redirect. Repeat these checks for your
own routes and issuer.

1. Record which issuer signs access tokens, which audience identifies
   the API and which scope permits one read. Check the client ID and
   API audience separately.
2. Check that the issuer can supply the JWT profile your reader expects.
   For opaque access tokens, use
   [introspection](protect-an-api.md#check-opaque-tokens-by-introspection).
   Keep the ID token at the client.
3. Test the 401, 403 and 200 cases against the deployed API. Confirm that
   browser pages still require sign-in and that actions using a session
   cookie still require CSRF protection.

If you later replace the login handler, check the
[callback and UserInfo result](add-sign-in.md#test-server-side-pkce-in-java)
as a separate change.

## An authorization server built on another library

When your app is its own authorization server, built on a library such as
Spring Authorization Server, phase A replaces the library and keeps your
users, clients, login page and database. The library's endpoints become the
`AuthorizationServer` routes, served with `udibo-oauth2-servlet`, as
[Host an authorization server](host-an-authorization-server.md) shows. Its storage becomes separate interfaces over the same tables:

| What the old library stores | Interface                                                                               |
| --------------------------- | --------------------------------------------------------------------------------------- |
| Clients and their secrets   | `ClientService` (`get`, `getAuthenticated`)                                             |
| Authorization codes         | `AuthorizationCodeService` (`save`, `get`, `revoke`)                                    |
| Access and refresh tokens   | `TokenStore` (`getToken`, `getRefreshToken`, `save`, `saveRefreshToken`, `revoke`)      |
| Code redemption             | `AuthorizationCodeTokenStore` (`exchangeCode`, and `revokeCode` for a code presented twice) |
| Refresh                     | `RefreshTokenStore` (`rotate`)                                                          |
| Scope decisions             | `TokenPolicy` (`acceptedScope`)                                                         |

`exchangeCode` and `rotate` each make a code exchange or a refresh one atomic
step: the claim of the old code or token and the save of the new one succeed
or fail together. Run each implementation through its contract suite in
`udibo-oauth2-testing` before relying on it
([Test your integration](testing.md)); the suites cover what hand-written
stores most often get wrong, such as two requests redeeming one code.

Plan the cutover as its own step, since clients that work today may need to
change first:

- **PKCE, `state` and grants.** The code grant requires an S256
  `code_challenge` by default. With `requirePkce(false)`,
  only confidential clients can omit the challenge. They must request and
  receive the `openid` scope, send a fresh `nonce` at authorization,
  authenticate at exchange and verify that nonce in the signed ID token
  before using any token.
  The authorization endpoint refuses a request without `state` and accepts
  only `response_type=code`, so an implicit-flow client is refused. The
  password grant (`PasswordGrant`) is not recommended and is removed in
  OAuth 2.1; keep it only while you move clients off it.
- **Stored secrets and tokens.** If the new stores keep digests where the old
  ones kept plain values, migrate the rows in one transaction, and treat
  backups from before the cutover as live credentials until their tokens
  expire.
- **Users' passwords.** Keep their hashes and upgrade them at sign-in, as
  [Migrate existing passwords](migrate-passwords.md) shows.
- **Rollback.** Keep the previous deployment and a backup until the new one
  has run through a full refresh-token lifetime.

### Check routing before you migrate from Spring Authorization Server

Compare the token URL your clients use with the servlet mapping. If you
use Spring Boot, [run the local token request](spring-boot.md#set-up-a-local-token-request).
From the example project, `gradle run` should print `200` for a token
request to `/oauth2/token`. Check that the issuer advertises the same
public path. The servlet mapping alone does not update discovery.

## An API that checks access tokens

An API does not have to move in phase A. If it checks the provider's tokens
with other code, such as Spring Security's `oauth2ResourceServer()` or Nimbus
JOSE + JWT, it can keep doing so while the client changes.

To move it, use a `ResourceServer` with a token reader, as
[Protect an API](protect-an-api.md) describes. `JwksTokenReader` checks JWT
access tokens against the issuer's published keys and by default accepts the
RFC 9068 profile: a `typ` of `at+jwt`, and `client_id`, `jti` and `sub`
claims. For an issuer that deviates, `types`, `clientIdClaim` and
`tokenIdClaim` name what it sends instead:

```java
import com.udibo.oauth2.Client;
import com.udibo.oauth2.JwksTokenReader;
import com.udibo.oauth2.User;
import java.util.List;

final class ProviderTokens {
  record ApiClient(String id) implements Client {}

  record ApiUser(String id) implements User {}

  static JwksTokenReader<ApiClient, ApiUser> reader() {
    return JwksTokenReader.<ApiClient, ApiUser>builder(
            "https://tenant.provider.example/", "https://api.example.com")
        // This provider signs access tokens as plain JWTs with an `azp` and a `uti` claim.
        .types(List.of("at+jwt", "JWT"))
        .clientIdClaim("azp")
        .tokenIdClaim("uti")
        .client(claims -> claims.get("azp") instanceof String id ? new ApiClient(id) : null)
        .user(claims -> claims.get("sub") instanceof String sub ? new ApiUser(sub) : null)
        .build();
  }

  private ProviderTokens() {}
}
```

Point the client ID claim at one the issuer's ID tokens do not carry and the
token ID claim at one unique to each token, and if you widen the types, give
the API an audience that is not a client ID, since an ID token's `aud` is
one. For opaque tokens, use `IntrospectionTokenReader`, or your own
`TokenReader` over the token table.

## Verify phase A

Phase A is done when, against the current provider and with nothing changed
there:

1. A signed-out visitor reaches the provider's sign-in page from a protected
   page and returns signed in to the page they asked for.
2. The sign-in request carries what the old one did: the same client ID,
   callback, scopes and provider-specific parameters, plus PKCE and `state`.
3. A user signed in before the deployment can still use the app, or signs in
   again in the way you planned and announced.
4. The API accepts a token the new client obtained, and still refuses a
   missing, altered or wrong-audience token.
5. Logging out ends the app's session and, where the provider advertises an
   `end_session_endpoint`, the provider's.
6. The previous deployment can be restored without touching the provider.

Run the same checks in CI without the provider's credentials by pointing the
app at a [local identity provider](run-a-local-identity-provider.md).
