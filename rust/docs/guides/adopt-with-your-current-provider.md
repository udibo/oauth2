# Adopt the crates with your current provider

You can move a Rust application onto these crates without changing where its
users sign in. Replace the OAuth library it uses today, and leave the issuer,
the users and the client registrations as they are. Changing the authorization
server then becomes a second, separate change.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

| Phase | Change | Verify before continuing |
| --- | --- | --- |
| A | Replace the OAuth client library. | The existing issuer still handles sign-in, and the API accepts tokens meant for it. |
| B | Register the application at the new issuer. | The callback returns to your app and your API checks the required scopes. |

If your Rust client already reads its issuer and registration from settings,
you may be able to reuse the sign-in code with a compatible provider.
[Test the JWT issuer and audience](protect-an-api.md#test-a-jwt-issuer-and-audience-offline)
before changing which tokens your API accepts. If the new issuer sends
opaque tokens, verify that the API can introspect them and check the
issuer, audience and scopes in the response.

When [moving to another authorization server](../../../typescript/docs/guides/migrate-passwords.md#move-to-another-authorization-server),
map each external account to the right local account. Decide how to end
old sessions and retire outstanding refresh tokens. Changing the issuer
setting does none of those things. Your app may need changes.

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

## An app that uses the `oauth2` or `openidconnect` crate

Replace the client with `DirectClient`, configured with the same issuer,
client ID, secret and callback. It discovers the endpoints, sends PKCE and
`state`, checks the `iss` in the callback, and refreshes tokens, which the
`oauth2` crate leaves to you. The
`udibo_oauth2::client` module docs (`cargo doc --open`) have a section on
coming from the `oauth2` crate that maps its calls one by one.

A browser app with a Rust backend should hold its tokens on the server: put
the [BFF](add-sign-in.md) in front of it. That can come after phase A.

Check these against the old code:

- **The ID token is verified.** `DirectClient` and the BFF check the
  signature of every `id_token` they receive against the provider's JWKS,
  then its issuer, audience and expiry. With an issuer the JWKS comes from
  discovery; with explicit endpoints, set `AuthorizationServerEndpoints::jwks`
  and `with_expected_issuer`. Check a token that reached you any other way
  with `DirectClient::verify_id_token`.
- **Private networks are refused.** `ReqwestHttpClient` will not call a
  private address unless built with `allow_private_network(true)`, which a
  provider on your own network or `localhost` needs.
- **An expired access token with no refresh token needs a new sign-in.**

## An authorization server built on another library

When your app is its own authorization server, built on a library such as
`oxide-auth`, phase A replaces the library and keeps your users, clients,
login page and database. The library's endpoints become the
`AuthorizationServer` routes, mounted on axum with `udibo-oauth2-axum`, as
[Host an authorization server](host-an-authorization-server.md) shows. Its
storage becomes separate traits over the same tables:

| What the old library stores | Trait                                                                                    |
| --------------------------- | ---------------------------------------------------------------------------------------- |
| Clients and their secrets   | `ClientService` (`get`, `get_authenticated`)                                             |
| Authorization codes         | `AuthorizationCodeService` (`save`, `get`, `revoke`)                                     |
| Access and refresh tokens   | `TokenStore` (`get_token`, `get_refresh_token`, `save`, `save_refresh_token`, `revoke`)  |
| Code redemption             | `AuthorizationCodeTokenStore` (`exchange_code`, and `revoke_code` for a code presented twice) |
| Refresh                     | `RefreshTokenStore` (`rotate`)                                                           |
| Scope decisions             | `TokenPolicy` (`accepted_scope`)                                                         |

`exchange_code` and `rotate` each make a code exchange or a refresh one atomic
step: the claim of the old code or token and the save of the new one succeed or
fail together. Run each implementation through its contract suite in
`udibo-oauth2-testing` before relying on it
([Test your integration](testing.md)); the suites cover what hand-written
stores most often get wrong, such as two requests redeeming one code.

Plan the cutover as its own step, since clients that work today may need to
change first:

- **PKCE, `state` and grants.** Keep S256 PKCE enabled. Public clients
  must always send a challenge. With `with_require_pkce(false)`, only a
  confidential client can omit it. The server needs an issuer and signing
  keys. The request and the approved scope must include `openid`. Send a
  fresh nonce at authorization and bind it to the browser session.
  Authenticate at redemption, then verify the signed ID token and compare
  its nonce with the saved value before using any tokens. The authorization
  endpoint refuses a request
  without `state` and accepts only `response_type=code`, so an implicit-flow
  client is refused. The password grant (`PasswordGrant`) is not
  recommended and is removed in OAuth 2.1; keep it only while you move
  clients off it.
- **Stored secrets and tokens.** If the new stores keep digests where the old
  ones kept plain values, migrate the rows in one transaction, and treat
  backups from before the cutover as live credentials until their tokens
  expire.
- **Users' passwords.** Keep their hashes and upgrade them at sign-in, as
  [Migrate passwords](migrate-passwords.md) shows.
- **Rollback.** Keep the previous deployment and a backup until the new one
  has run through a full refresh-token lifetime.

### Check routing before you migrate from oxide-auth

Compare the token URL your clients use with the one the issuer advertises.
If you use Axum, [run the in-memory routing check](axum.md#keep-discovery-at-the-issuer-root).
In the example project, `cargo run` reads the token URL from discovery.
A GET to the advertised `/oauth/token` path returns `405`. The test also
checks that the old `/token` path returns `404`. Test a token request
separately before switching clients.

## An API that checks access tokens

An API does not have to move in phase A. If it checks the provider's tokens
with other middleware, such as `jsonwebtoken`, it can keep doing so while the
client changes.

To move it, use a `ResourceServer` with a token reader, as
[Protect an API](protect-an-api.md) describes. `JwksTokenReader` checks JWT
access tokens against the issuer's published keys and by default accepts the
RFC 9068 profile: a `typ` of `at+jwt`, and `client_id`, `jti` and `sub`
claims. For an issuer that deviates, `with_types`, `with_client_id_claim` and
`with_token_id_claim` name what it sends instead. Point the client ID claim at
one the issuer's ID tokens do not carry and the token ID claim at one unique
to each token, and if you widen the types, give the API an audience that is
not a client ID, since an ID token's `aud` is one. For opaque tokens, use
`IntrospectionTokenReader`, or your own `TokenReader` over the token table.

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
