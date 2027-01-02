# Use Udibo's identity service

Udibo handles sign-in and issues tokens. Your Python backend completes
the callback, maintains a session and checks access to your data.

If you switch issuers, a compatible client may reuse its callback code
with new settings. [Check the new registration](adopt-with-your-current-provider.md#before-you-change-code),
including the callback URL and scopes. Test that your API checks the new
issuer and the expected audience. Plan how to map accounts and end old
sessions. Your app may need code changes if the claims or token format
differ.

You need a Udibo account to register your application;
[create one](https://www.udibo.com/create-account) if you have none. To develop without
one, use [the local identity provider](run-a-local-identity-provider.md) or
the [`app-with-external-auth` example](../../examples/app-with-external-auth/README.md).

## What you need

Register a confidential application in your tenant's dashboard, as described
in [Connect your first application](https://www.udibo.com/docs/identity/get-started).
Gather these values for your backend.

| Value                | Use                                                                          |
| -------------------- | ---------------------------------------------------------------------------- |
| Issuer URL           | Your tenant's issuer, `https://{tenant-id}.udibo.com`; not your app's origin |
| Client ID and secret | The registration for your backend; keep the secret on the server             |
| Callback URL         | An exact registered URL, such as `https://app.example.com/auth/callback`     |
| Token validation     | Introspection or JWKS, as configured for the application                     |

For sign-in with session renewal, check **Authorization code** and
**Refresh token** under **More settings** → **Grants**. A new server app
starts with both selected. For a saved application, choose **Edit** →
**How it signs in** → **Grants**.

After saving, copy the client ID. Open **Credentials** and choose
**Create new secret**. Store the secret on the server when it appears.
You can only see it once.

Request `openid` in your sign-in request. Add `profile` or `email` if your app
needs those claims. The **Allowed scopes** field on the registration form
is for machine clients. Requesting `offline_access` alone won't enable
the **Refresh token** grant.

Use separate registrations and secrets for development and production.

## Sign users in

Mount the backend-for-frontend from [Sign users in](add-sign-in.md).
It uses `AUTH_ISSUER` to discover the tenant's endpoints. Set
`AUTH_CALLBACK_URL` to the exact URL you registered for your application.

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
check endpoint with the caller's access token.

Ada wants to edit or delete “Field notes” (`post-42`) at Northwind Press
(`org-2`). Load the post from trusted storage. Its `organizationId` tells
you where to check both permissions.

<!-- sample: check-permissions -->
```python no_run
from udibo.oauth2 import TemporarilyUnavailableError, transport
from udibo.oauth2.client import CheckResource, check_permissions


async def check_post(
    endpoint: str, access_token: str, post: dict[str, str], client: transport.HttpTransport
) -> list[str]:
    """Report access to a post in its owning organization."""
    post_id = post["id"]
    permissions = ["posts:write", "posts:delete"]
    try:
        answer = await check_permissions(
            endpoint,
            access_token,
            permissions,
            resource=CheckResource(type="organization", id=post["organizationId"]),
            transport=client,
        )
    except TemporarilyUnavailableError:
        return [f"{post_id} check: temporarily unavailable"]

    lines: list[str] = []
    for permission in permissions:
        action = permission.removeprefix("posts:")
        decision = "allowed" if answer.results[permission] else "denied"
        lines.append(f"{post_id} {action}: {decision}")
    return lines
```

[Download the Python example](https://www.udibo.com/examples/check-permissions/python.tar.gz)
and unpack it. With Python 3.11 or later, install the dependencies in the
extracted directory and run the last command offline.

```sh
python3 -m venv .venv
.venv/bin/python -I -m pip install -r requirements.txt
.venv/bin/python -I main.py
```

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

A local transport returns two responses. The first lets Ada edit the post
and denies deletion. The next check gets HTTP 503. The client raises
`TemporarilyUnavailableError`, so the app defers the operation until it
can get a decision.

The answer covers only the named organization. The client raises an error
if the response names another resource or leaves out a permission. For live
checks, pass your tenant's check endpoint and reuse an
`AiohttpTransport` from `udibo.oauth2.transport` across calls.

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
