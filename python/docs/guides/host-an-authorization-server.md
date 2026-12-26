# Host an authorization server

Run your own OAuth 2.0 and OpenID Connect authorization server inside your
ASGI app, when you want to own sign-in, consent and user data and issue tokens
to your own pages, your API and other clients.

If you only need users to sign in, a hosted provider such as Udibo saves you
running and patching this server; see [Sign users in](add-sign-in.md). The
two paths share the BFF and resource server, so you can move between them.

If you are moving from another Python library, see
[Authlib alternatives](https://www.udibo.com/docs/identity/compare/authlib-alternatives) or
[Django OAuth Toolkit alternatives](https://www.udibo.com/docs/identity/compare/django-oauth-toolkit-alternatives).

```sh
pip install udibo-oauth2
```

Before connecting your stores, [find the token endpoint in Python](../../README.md#try-a-python-oauth2-server-in-20-lines)
with an in-memory issuer. Then check that your ASGI app serves the
token URL its own metadata advertises.

## The pieces

| Piece | What it does |
| ----- | ------------ |
| `Client`, `User` | Your client and user types; subclass the frozen dataclasses with your own fields |
| Services (`ClientService`, `TokenStore`, `AuthorizationCodeService`, ...) | Persist clients, tokens and codes; you implement the Protocols over your database |
| `TokenPolicy`, `TokenGenerator` | Decide scope and lifetimes, and mint token values; `default_token_policy()` and `opaque_token_generator()` fit most apps |
| `AuthorizationServerServices` | Hands the server those services |
| `AuthorizationServerGrants` | Which grant types the token endpoint accepts |
| `authenticate_user` | Signs the user in for `/authorize`, with your sign-in pages |
| `AuthorizationServer.asgi_app` | Serves every endpoint as one ASGI app |

A grant that needs a service checks for it when the server is built: the
authorization code grant needs an `authorization_code_service`, and the
refresh token grant a token store that can rotate refresh tokens. A missing
one raises at startup instead of failing a request.

## Services over your stores

Each service is a `typing.Protocol`, so any class with the right async
methods fits. Development can start on the in-memory services from
`udibo.oauth2.testing`; production replaces each with one over your database.

For each grant you enable, [check which storage Protocols it needs](../extension-points.md#authorization-server-udibooauth2server).
For example, a refresh token store must rotate tokens atomically.

Check each of your own services with the matching contract suite (see
[Test your integration](testing.md)). The suites cover the races and edge
cases a store must get right, such as a code redeemed twice at once.

## Sign users in for `/authorize`

The server does not render pages. When a browser reaches `/authorize`, it
calls your `authenticate_user` coroutine with the request and what the
request asks of the sign-in. Return an `AuthenticatedUser` for a signed-in
user, a `Response` with your sign-in page or a redirect to it, or `None` to
deny. Under ASGI, read your session from `request.extensions["asgi.scope"]`.
Your sign-in page must check that `return_to` is a local path before it
redirects there: `udibo.oauth2.url.safe_return_to` does that.

`AuthorizeAuthenticationRequest` carries what the request asks, such as
`prompt=login` and `max_age`. Set `reauthenticated` and
`authentication_context` on `AuthenticatedUser` when the user signed in for
this request; the server checks them before it issues a code. Set `actor` (an
RFC 8693 `ActorClaim`) when someone acts as the user, such as a support
person: the access token names it in `act` and no refresh token is issued.
Refuse device approvals and credential changes in your own routes while
someone acts as a user.

`udibo.oauth2.identity` supplies the sign-in itself: see
[Add login over your database](add-login.md), then [MFA](add-mfa.md),
[passkeys](add-passkeys.md), [passwordless sign-in](passwordless.md),
[external sign-in](social-sign-in.md) and
[password migration](migrate-passwords.md).

A consent step is a second coroutine, `handle_consent`. Leave it out for your
own first-party clients; add it before third-party clients can ask for access.

In Django, [mount the authorization endpoint](django.md#implement-an-oauth-authorization-endpoint-in-django)
with `endpoint_view` and pass your sign-in callback. Check that the URL in
issuer metadata reaches the same view.

## Build and mount the server

Turn on the grants you use and serve the app. `asgi_app` serves `/authorize`,
`/token`, `/revoke`, `/introspect`, the metadata documents and, with signing
keys, `/userinfo`, `/jwks` and `/end_session`.

```python no_run
from urllib.parse import quote

from udibo.oauth2 import Client, User
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    RefreshTokenGrant,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)

# In-memory services for development; replace each with your own.
users = MemoryUserService[User]()
clients = MemoryClientService[Client, User](user_service=users)
codes = MemoryAuthorizationCodeService[Client, User](client_service=clients, user_service=users)
tokens = MemoryTokenStore[Client, User](
    client_service=clients, user_service=users, authorization_code_service=codes
)


async def signed_in_user(request: Request) -> User | None:
    """Look up the user your sign-in page signed in, from your session cookie."""
    del request
    return None


async def sign_in(
    request: Request, authentication: AuthorizeAuthenticationRequest[Client], /
) -> AuthenticatedUser[User] | Response | None:
    del authentication
    user = await signed_in_user(request)
    if user is not None:
        return AuthenticatedUser(user=user)
    back = quote(request.url.removeprefix("https://auth.example.com"), safe="")
    return Response(status=303, headers=(("location", f"/login?return_to={back}"),))


server = AuthorizationServer[Client, User](
    issuer="https://auth.example.com",
    services=AuthorizationServerServices(
        client_service=clients,
        token_service=tokens,
        token_policy=default_token_policy(),
        token_generator=opaque_token_generator(),
        authorization_code_service=codes,
    ),
    grants=AuthorizationServerGrants(
        authorization_code=AuthorizationCodeGrant(),
        refresh_token=RefreshTokenGrant(),
    ),
)
app = server.asgi_app(authenticate_user=sign_in)  # e.g. `uvicorn main:app`
```

The app serves each endpoint at its default path, which is where the metadata
documents say they are. To mount it under a prefix such as `/oauth2`, pass the
matching `*_endpoint` URLs, and keep the metadata documents at the issuer's
root. With Django use `authorization_server_urls(server, ...)`, and with Flask
`authorization_server_blueprint(server, ...)`. The client credentials, device
authorization (RFC 8628), password and token exchange (RFC 8693) grants turn
on the same way.

## Test the framework routes

Run a check in your framework before pointing another application at the server.

- [FastAPI](fastapi.md) checks discovery at the issuer root and uses the
  advertised token endpoint on a mounted ASGI app.
- [Django](django.md#test-a-token-request-with-csrf-checks-enabled) reads
  the token URL from OAuth metadata and tests it alongside a form
  that still needs a CSRF token.
- [Flask](flask.md) issues and revokes a token on the same blueprint.

## Test client credentials in Python

Use the [client credentials grant](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4)
for service-to-service authentication when a worker acts on its own
behalf. A reporting job might need to read organizations. It should
receive no permission to change them. Register a confidential client
for that job and restrict its allowed scopes at the issuer.

Test both decisions before connecting a live worker. This example uses
`DirectClient.get_client_credentials_token` with an
[in-process tenant](testing.md#test-an-app-that-signs-in-with-udibo).
The fixture recognizes both scopes but only grants read to this client.

Install `python -m pip install "udibo-oauth2[testing]"` in a
Python 3.11+ environment. Save this as `service.py` and run
`python service.py`.

```python
import asyncio
from secrets import token_urlsafe

from udibo.oauth2 import OAuth2Error
from udibo.oauth2.client import DirectClient
from udibo.oauth2.testing import FakeTenantClient, create_fake_tenant


async def main() -> None:
    tenant = await create_fake_tenant(issuer="https://issuer.example")
    secret = token_urlsafe(32)
    read = "identity:organizations:read"
    write = "identity:organizations:write"
    await tenant.add_client(
        FakeTenantClient(
            id="reports",
            secret=secret,
            grants=("client_credentials",),
            scopes=(read,),
        )
    )

    async with DirectClient(
        issuer=tenant.issuer,
        client_id="reports",
        client_secret=secret,
        transport=tenant.transport,
    ) as worker:
        token = await worker.get_client_credentials_token(scope=read)
        assert token.scope == read
        try:
            await worker.get_client_credentials_token(scope=write)
        except OAuth2Error as error:
            assert error.is_upstream and error.code == "invalid_scope"
        else:
            raise AssertionError("Unexpected write grant")
    print("Read granted. Write refused.")


asyncio.run(main())
```

Expect `Read granted. Write refused.` The second request has valid
credentials but asks for an unapproved scope. The test requires
`invalid_scope`. An authentication error or network failure also fails
the test.

The temporary secret exists only in this process. Load a deployed
worker's credential from secret storage. The [API](protect-an-api.md)
still needs to validate the token and require the scope for each route.
For a task that acts on behalf of a signed-in user, start with
[browser sign-in](add-sign-in.md).

## Turn on OpenID Connect

Give the server signing keys and it issues ID tokens, serves UserInfo and
publishes its JWKS. Generate a key with the CLI, keep it in your secret
manager, and load it at startup:

```sh
udibo-oauth2 oidc keygen > signing-key.json
```

```python no_run
import json
import os

from udibo.oauth2.server import StaticSigningKeyProvider, import_signing_key_jwk

key = import_signing_key_jwk(json.loads(os.environ["OIDC_SIGNING_KEY"]))
signing_keys = StaticSigningKeyProvider([key])
# AuthorizationServer(..., signing_keys=signing_keys, require_oidc=True)
```

`udibo-oauth2 oidc rotate` replaces the key and keeps the old one published
until the tokens it signed expire. Its output is a `{"current": [...],
"previous": [...]}` set: import each JWK and serve them with
`RotatingSigningKeyProvider(current=[...], previous=[...])`.
`user_claims` adds profile claims to ID tokens and UserInfo; keep it free of
side effects, because the token endpoint calls it before the token is saved.
To issue JWT access tokens (RFC 9068) instead of opaque ones, pass
`jwt_token_generator(signing_keys=..., issuer=...)` as the services'
`token_generator`.

A grant of your own should call
`await server.create_token_response(token, context, grant=self)` after it
builds the token and before the store call that saves it. The server builds
the ID token there, so a failure saves nothing.

## Check your own tokens in-process

`server.resource_server` is a `ResourceServer` over the same token store, so
your API checks the tokens this server issues without introspection. Use it
exactly as [Protect an API](protect-an-api.md) uses one, and pass it to
`Bff(resource_server=...)` when your own pages sign in through a BFF.

## See it run

The [`app-with-own-auth` example](../../examples/app-with-own-auth/README.md)
is a full server in one FastAPI process: a sign-in page over the identity
service, a per-user scope cap in its token policy, ID tokens, end-session, a
BFF for its own page that reaches the token endpoint in process, and a
resource server over the same token store.

## Bind authorization codes to a DPoP key

When the server enables DPoP, a client can include one `dpop_jkt` on the
authorization request (RFC 9449 §10). Use the unpadded base64url SHA-256
JWK thumbprint. Repeated or malformed values yield `invalid_request`.
Persist `AuthorizationCode.dpop_jkt` unchanged through save and lookup.
Exchange requires a proof from the same key. A missing or different key
yields `invalid_grant`. With DPoP disabled the server ignores the parameter.
To test a custom store, set `supports_dpop_jkt = True` on your
`AuthorizationCodeServiceContract` subclass.

## Before you deploy

- Replace every in-memory service with one over a shared database, and run
  its contract suite in your tests.
- Serve over HTTPS, and register exact redirect URIs for each client.
- Keep PKCE required and confidential clients' secrets on servers.
- Rotate signing keys on a schedule with `oidc rotate`.

