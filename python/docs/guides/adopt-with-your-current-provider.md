# Adopt the package with your current provider

You can move a Python application onto this package without changing where
its users sign in. Replace the OAuth library it uses today, and leave the
issuer, the users and the client registrations as they are. Changing the
authorization server then becomes a second, separate change.

| Phase | What changes                                                | What stays                                        |
| ----- | ----------------------------------------------------------- | ------------------------------------------------- |
| A     | The code that speaks OAuth 2.0 and OpenID Connect           | The issuer, users and client registrations        |
| B     | The issuer the app trusts, its clients, and where users are | The application code from phase A                 |

Doing phase A first keeps each change small enough to verify and to undo. If
sign-in breaks against a hosted provider, the cause is the new code, because
nothing at the provider moved. Phase B, such as moving to Udibo or to your own
server, is described in
[Move to another authorization server](../../../typescript/docs/guides/migrate-from-another-provider.md#move-to-another-authorization-server);
it changes configuration, not code.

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

## An app that uses Authlib or requests-oauthlib

Replace the client with `DirectClient` from `udibo.oauth2.client`, configured
with the same issuer, client ID, secret and callback. It discovers the
endpoints, sends PKCE and `state`, checks the `iss` in the callback, and
refreshes tokens. Provider-specific parameters, such as an `audience`, go in
`authorization_params`.

A browser app with a Python backend should hold its tokens on the server: put
the [BFF](add-sign-in.md) in front of it. That can come after phase A.

Check these against the old code:

- **The ID token is verified.** `DirectClient` and the BFF check the
  signature of every `id_token` they receive against the provider's JWKS,
  then its issuer, audience and expiry. With an issuer the JWKS comes from
  discovery; with explicit `endpoints`, set `AuthorizationServerEndpoints(jwks=...)`
  and `expected_issuer`. Check a token that reached you any other way with
  `await client.verify_id_token(id_token)`.
- **Private networks.** `DirectClient` reaches private and loopback
  addresses by default, for a provider on your own network; build it with
  `allow_private_network=False` when the issuer can come from untrusted
  input. A bare `AiohttpTransport()`, the token readers' default transport,
  `check_permissions` and `bff.proxy` refuse private addresses unless you
  pass `AiohttpTransport(allow_private_network=True)`.
- **Calls are async.** The client and the BFF are `asyncio` code. A WSGI app
  reaches them through the Django and Flask adapters, which run them on one
  background event loop (`udibo.oauth2.sync.LoopRunner`).
- **An expired access token with no refresh token needs a new sign-in.**

## An authorization server built on another library

When your app is its own authorization server, built on a library such as
Authlib's server or django-oauth-toolkit, phase A replaces the library and
keeps your users, clients, login page and database. The library's endpoints
become the `AuthorizationServer` app, as
[Host an authorization server](host-an-authorization-server.md) shows. Its
storage becomes separate Protocols over the same tables:

| What the old library stores | Protocol                                                                                 |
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
`udibo.oauth2.testing.contract` before relying on it
([Test your integration](testing.md)); the suites cover what hand-written
stores most often get wrong, such as two requests redeeming one code.

Plan the cutover as its own step, since clients that work today may need to
change first:

- **PKCE, `state` and grants.** The code grant requires an S256
  `code_challenge` from every client unless built with
  `AuthorizationCodeGrant(require_pkce=False)`. The authorization endpoint
  refuses a request without `state` and accepts only `response_type=code`, so
  an implicit-flow client is refused. The password grant (`PasswordGrant`) is
  not recommended and is removed in OAuth 2.1; keep it only while you move
  clients off it.
- **Stored secrets and tokens.** If the new stores keep digests where the old
  ones kept plain values, migrate the rows in one transaction, and treat
  backups from before the cutover as live credentials until their tokens
  expire.
- **Users' passwords.** Keep their hashes and upgrade them at sign-in with a
  `LegacyPasswordVerifier` (`udibo.oauth2.identity.migration`).
- **Rollback.** Keep the previous deployment and a backup until the new one
  has run through a full refresh-token lifetime.

## An API that checks access tokens

An API does not have to move in phase A. If it checks the provider's tokens
with other code, such as PyJWT, it can keep doing so while the client
changes.

To move it, use a `ResourceServer` with a token reader, as
[Protect an API](protect-an-api.md) describes. `JwksTokenReader` checks JWT
access tokens against the issuer's published keys and by default accepts the
RFC 9068 profile: a `typ` of `at+jwt`, and `client_id`, `jti` and `sub`
claims. For an issuer that deviates, `types`, `client_id_claim` and
`token_id_claim` name what it sends instead. Point the client ID claim at one
the issuer's ID tokens do not carry and the token ID claim at one unique to
each token, and if you widen the types, give the API an audience that is not
a client ID, since an ID token's `aud` is one. For opaque tokens, use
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
