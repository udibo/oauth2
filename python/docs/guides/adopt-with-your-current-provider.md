# Adopt the package with your current provider

You can move a Python application onto this package without changing where
its users sign in. Replace the OAuth library it uses today, and leave the
issuer, the users and the client registrations as they are. Changing the
authorization server then becomes a second, separate change.

For Keycloak, node-oidc-provider, Dex or Ory Hydra, check the
[provider settings for refresh, introspection and sign-out](../../../docs/deploy-across-environments.md#settings-for-existing-providers)
before testing the registration.

| Phase | Change | Verify before continuing |
| --- | --- | --- |
| A | Replace the OAuth client library. | The existing issuer still handles sign-in and the API accepts the expected access tokens. |
| B | Register the app at the new issuer. | Callbacks, scopes, token validation and account mapping work with the new registration. |

If your app configures `DirectClient` from settings, a compatible provider
may let you reuse the callback code. Check that the API validates the
new issuer and expected audience. Check how the app identifies users. In the [two-provider example](#use-two-openid-connect-providers-in-python),
both issuers return subject `42` for different accounts. Keep the issuer
and subject together when looking up an account.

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

## Use two OpenID Connect providers in Python

If users can choose a work or school account, keep a registration for
each issuer. Choose the issuer from a fixed list when sign-in starts.
Give each provider its own callback URL. Save the choice with that
browser's pending request and check it against the callback route before
exchanging the code. A callback parameter must never choose the token
endpoint.

An account key includes both the issuer and the subject. Two providers can
each sign in a person with subject `42`. Keep those accounts separate,
even if they share an email address. The
[OpenID Connect identifier rules](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability)
explain which claims an app can use across sign-ins.

Save the code below as `providers.py` and run it with Python 3.11 or later.
Both providers run in memory. Each sign-in has its own client, temporary
secret and stores.

```sh
python -m pip install "udibo-oauth2[testing]"
python providers.py
```

```python
import asyncio
from secrets import token_urlsafe
from urllib.parse import urlsplit

from udibo.oauth2.client import (
    DirectClient,
    MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage,
)
from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.http import Request
from udibo.oauth2.testing import FakeTenantClient, FakeTenantUser, create_fake_tenant


PROVIDERS = {
    "work": ("https://work.example", "https://app.example/login/work/callback"),
    "school": ("https://school.example", "https://app.example/login/school/callback"),
}


async def sign_in(name: str) -> tuple[str, str]:
    issuer, callback = PROVIDERS[name]
    tenant = await create_fake_tenant(issuer=issuer)
    secret = token_urlsafe(32)
    await tenant.add_client(FakeTenantClient(id="web", secret=secret, redirect_uris=(callback,)))
    await tenant.add_user(FakeTenantUser(id="42", username="ada"))
    tenant.sign_in_as("42")

    async with DirectClient(
        issuer=issuer,
        client_id="web",
        client_secret=secret,
        redirect_uri=callback,
        transport=tenant.transport,
        auth_request_storage=MemoryAuthRequestStorage(),
        refresh_token_storage=MemoryRefreshTokenStorage(),
    ) as client:
        login = await client.login(scope="openid")
        redirect = await tenant.handle(Request(method="GET", url=login.url))
        location = redirect.header("location")
        assert location is not None
        returned = urlsplit(location)
        assert returned._replace(query="").geturl() == callback

        # Test the issuer check in isolation before the normal callback.
        try:
            await client.verify_authorization_response_issuer([("iss", "https://other.example")])
        except InvalidRequestError:
            pass
        else:
            raise AssertionError("Expected an issuer mismatch")

        result = await client.handle_authorization_callback(returned.query)
        assert result.tokens.id_token is not None
        profile = await client.get_user_info()
        assert profile["sub"] == "42"
        return issuer, profile["sub"]


async def main() -> None:
    work = await sign_in("work")
    school = await sign_in("school")
    assert work[1] == school[1] and work != school
    print("Same subject, two accounts")


asyncio.run(main())
```

Expect `Same subject, two accounts`. The explicit check tests a wrong
issuer before the normal exchange. `handle_authorization_callback`
validates a supplied `iss` and requires it when the provider advertises
support. For providers that omit it, the distinct redirect URIs still
let the app check the provider chosen at sign-in. See
[RFC 9700 §4.4.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4.2).

This test calls both clients directly. In the deployed app, bind each
pending request to its browser, expire it and consume it once. Replace
the generated secrets with the credentials of the two registrations.
[Test a server-side callback](testing.md#test-a-server-side-callback)
before moving real users.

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

Import `AuthorizationCodeTokenStore` and `RefreshTokenStore` from
`udibo.oauth2.server`. The [Python import map](../../EXPORTS.md#udibooauth2serverauthorization)
lists the other storage and policy types alongside their TypeScript names.

`exchange_code` and `rotate` each make a code exchange or a refresh one atomic
step: the claim of the old code or token and the save of the new one succeed or
fail together. Run each implementation through its contract suite in
`udibo.oauth2.testing.contract` before relying on it
([Test your integration](testing.md)); the suites cover what hand-written
stores most often get wrong, such as two requests redeeming one code.

Plan the cutover as its own step, since clients that work today may need to
change first:

- **PKCE, `state` and grants.** The code grant requires an S256
  `code_challenge` by default. With `AuthorizationCodeGrant(require_pkce=False)`,
  only confidential clients can omit the challenge. They must request and
  receive the `openid` scope, send a fresh `nonce` at authorization,
  authenticate at exchange and verify that nonce in the signed ID token
  before using any token.
  The authorization endpoint
  refuses a request without `state` and accepts only `response_type=code`, so
  an implicit-flow client is refused. The password grant (`PasswordGrant`) is
  not recommended and is removed in OAuth 2.1; keep it only while you move
  clients off it.
- **Stored secrets and tokens.** If the new stores keep digests where the old
  ones kept plain values, migrate the rows in one transaction, and treat
  backups from before the cutover as live credentials until their tokens
  expire.
- **Users' passwords.** Keep their hashes and upgrade them at sign-in, as
  [Migrate passwords](migrate-passwords.md) shows.
- **Rollback.** Keep the previous deployment and a backup until the new one
  has run through a full refresh-token lifetime.

### Check routing before you migrate from Authlib

Compare the token URL your clients use with the path you mount. If you
use Django, [run the token and form checks](django.md#test-a-token-request-with-csrf-checks-enabled).
The command `python check_django.py` should print `403 200`. Django
refuses the profile form without its CSRF token and accepts the worker's
token request.

For FastAPI, [check the URL in discovery](fastapi.md#check-the-route-a-client-will-take).
The command `python check_fastapi.py` should print the token URL followed
by `403 200`. Both form requests for a token succeed. The two status codes
come from `/reports`, which requires the `reports:read` scope.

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
