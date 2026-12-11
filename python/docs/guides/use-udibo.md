# Use Udibo's identity service

Udibo runs sign-in and issues tokens for your application, and keeps that
service patched, so your Python backend only completes the callback, keeps a
session and protects its data. Everything here uses the same package as
self-hosting, so moving from your own authorization server to Udibo, or back,
changes configuration rather than code.

You need a Udibo account to register your application; see
[udibo.com](https://www.udibo.com/) for how to get one. To develop without
one, use [the local identity provider](run-a-local-identity-provider.md) or
the [`app-with-external-auth` example](../../examples/app-with-external-auth/README.md).

## What you need

Register a confidential application in your tenant's dashboard, as described
in [Connect your first application](https://www.udibo.com/docs/identity/get-started).
The application's page shows these values:

| Value                | Use                                                                          |
| -------------------- | ---------------------------------------------------------------------------- |
| Issuer URL           | Your tenant's issuer, `https://{tenant-id}.udibo.com`; not your app's origin |
| Client ID and secret | The registration for your backend; keep the secret on the server             |
| Callback URL         | An exact registered URL, such as `https://app.example.com/auth/callback`     |
| Allowed scopes       | The identity claims and API permissions your app may request                 |
| Token validation     | Introspection or JWKS, as configured for the application                     |

Use separate registrations and secrets for development and production.

## Sign users in

Mount the backend-for-frontend from [Sign users in](add-sign-in.md) with the
tenant's issuer, your client ID and secret, and your callback URL. The BFF
reads the tenant's endpoints from its discovery document, so the issuer is the
only URL you configure.

<!-- sample: sign-in -->
```python no_run
import os

from fastapi import FastAPI

from udibo.oauth2.bff import (
    Bff,
    EncryptedCookieAuthRequestStorage,
    EncryptedCookieSessionStore,
)
from udibo.oauth2.client import DirectClient

client_id = os.environ["AUTH_CLIENT_ID"]
cookie_secret = os.environ["AUTH_COOKIE_SECRET"]
client = DirectClient(
    issuer=os.environ["AUTH_ISSUER"],
    client_id=client_id,
    client_secret=os.environ["AUTH_CLIENT_SECRET"],
    redirect_uri=os.environ["AUTH_CALLBACK_URL"],
    scope=os.environ["AUTH_SCOPES"],
)
bff = Bff(
    client=client,
    session_store=EncryptedCookieSessionStore(secret=cookie_secret, key_context=client_id),
    auth_request_storage=EncryptedCookieAuthRequestStorage(
        secret=cookie_secret, key_context=client_id
    ),
)

app = bff.asgi(FastAPI())
```

`bff.asgi` serves `/auth/login`, `/auth/callback`, `/auth/logout` and
`/auth/session` in front of your FastAPI app.

## Protect your API

Check the tokens the tenant issues as in [Protect an API](protect-an-api.md):
`JwksTokenReader` with the tenant's issuer and your API's audience for JWT
access tokens, or `IntrospectionTokenReader` at the tenant's introspection
endpoint for opaque ones.

Udibo tokens can carry an organization and the user's roles and permissions
in it. `require(resource_server, RequireConditions(...))` checks them on a
route, after the token was accepted, without another call to the tenant.

## Ask about permissions the token cannot answer

A token's claims answer for the organization it was issued in, as of when it
was issued. For anything else, such as another organization, one of your own
resources, or a decision that must be current, ask the tenant's permission
check endpoint with the caller's access token:

<!-- sample: check-permissions -->
```python no_run
from udibo.oauth2.client import CheckResource, check_permissions


async def can_write_posts(access_token: str, organization_id: str) -> bool:
    answer = await check_permissions(
        "https://tenant-id.udibo.com/api/check",
        access_token,
        ["posts:write"],
        resource=CheckResource(type="organization", id=organization_id),
    )
    return answer.results["posts:write"]
```

The answer covers only the resource you name. An answer that does not match
the question, such as one about another resource or one that leaves out an
asked permission, is refused as an error rather than read as a denial. Pass a
long-lived `transport=AiohttpTransport()` from `udibo.oauth2.transport` when
you check often, so each call reuses its connections.

## Test the integration

`FakeTenant` from `udibo.oauth2.testing` answers like a tenant in-process:
discovery, sign-in, tokens, introspection, UserInfo, JWKS, the permission
check and the organization endpoints. Seed users, clients and organizations,
choose who signs in next, and run your app's tests with no network. See
[Test your integration](testing.md#test-an-app-that-signs-in-with-udibo).

Before you go live, also check by hand that:

- An expired access token is refreshed and the session continues.
- Signing out ends the session, and a revoked session cannot be restored by a
  refresh already in flight.
- A user without a permission gets `403` from the routes that need it.
