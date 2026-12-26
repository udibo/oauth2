# External sign-in

Let users sign in to your app with an account they already have elsewhere.
`ExternalAuthFlow` runs the redirect to the provider and back, checks the
answer, and hands you a verified `ExternalProfile`. It stores nothing: you
keep one small value between the two requests, and you decide what the
profile means for your accounts.

This builds on [Add login over your database](add-login.md); external
sign-in is one more way for your sign-in page to find out who the user is.
Everything here is in `udibo.oauth2.identity.external`.

## How the pieces fit

| Piece                   | Who writes it | What it does                                                        |
| ----------------------- | ------------- | ------------------------------------------------------------------- |
| A connector             | The package   | `oidc_provider`, `google_provider`, `microsoft_provider`, `apple_provider`, `github_provider`, `discord_provider`, or `oauth2_provider` |
| `ExternalAuthFlow`      | The package   | Builds the redirect, checks the callback, redeems the code          |
| `ExternalAuthTransient` | You keep it   | The attempt's `state`, PKCE verifier and nonce, between the two requests |
| An identities table     | You           | Maps `(provider, subject)` to your users                            |
| Your session            | You           | Starts once you have resolved the profile to an account             |

Every connector sends its requests through an `HttpTransport` (an
`AiohttpTransport` unless you pass `transport=`), with a 10-second deadline
and a 64 KiB response cap.

## Configure a provider

Use a virtual environment with Python 3.11 or newer. Run
`python -m pip install udibo-oauth2`. Save one example below as
`connector.py` and run `python connector.py`. Each example checks the
connector's settings and prints its ID. It uses a disposable secret and
makes no request to the provider.

**Google.** The Google preset uses OpenID Connect (OIDC) with
`https://accounts.google.com` as the issuer. It discovers the endpoints
when you start sign-in. Expect `google`.

```python
from secrets import token_urlsafe

from udibo.oauth2.identity.external import ExternalAuthFlow, google_provider

google = ExternalAuthFlow(
    provider=google_provider(client_id="demo-web", client_secret=token_urlsafe(32))
)
assert google.provider.uses_pkce and google.provider.uses_nonce
print(google.provider.id)
```

**GitHub.** The GitHub connector uses PKCE without an OIDC nonce.
Expect `github`.

```python
from secrets import token_urlsafe

from udibo.oauth2.identity.external import ExternalAuthFlow, github_provider

github = ExternalAuthFlow(
    provider=github_provider(client_id="demo-web", client_secret=token_urlsafe(32))
)
assert github.provider.uses_pkce and not github.provider.uses_nonce
print(github.provider.id)
```

**Another OpenID Connect provider.** Choose a distinct ID for each
trusted issuer. Expect `corp`.

```python
from secrets import token_urlsafe

from udibo.oauth2.identity.external import ExternalAuthFlow, oidc_provider

company = ExternalAuthFlow(
    provider=oidc_provider(
        issuer="https://login.example",
        client_id="demo-web",
        client_secret=token_urlsafe(32),
        id="corp",
        display_name="Example Corp",
    )
)
assert company.provider.uses_pkce and company.provider.uses_nonce
print(company.provider.id)
```

For a real sign-in, register the app and its exact callback URL with
the provider. Load that registration's client ID and secret from your
server's configuration in place of the demo values. For a custom OIDC
connector, set the trusted issuer too. The [two routes](#the-two-routes)
below use `https://example.com/auth/google/callback` as an example.

`oidc_provider` reads the issuer's discovery document and verifies the
ID token's signature, issuer, audience, expiry and nonce. To see why
two providers can return the same subject for different people, run
the [two-issuer example](adopt-with-your-current-provider.md#use-two-openid-connect-providers-in-python).

### Sign in with Microsoft

Choose who can sign in to your application in Microsoft’s global cloud.
National clouds are unsupported.

- `common` accepts work, school and personal accounts.
- `organizations` accepts work and school accounts only.
- A directory GUID such as `72f988bf-86f1-41af-91ab-2d7cd011db47` restricts
  sign-in to that Microsoft Entra directory.

In Microsoft Entra, open **App registrations** and choose supported account
types that match `audience`. Register the exact callback URL (for example,
`https://example.com/auth/microsoft/callback`) as a **Web** redirect URI. Use
the application (client) ID and the client secret’s **value**. The secret ID
will not work. Store the value on the server and replace it before it expires.

Run this as `connector.py` in the virtual environment above. It prints
`microsoft`. The example uses disposable credentials and makes no network
requests.

```python
from secrets import token_urlsafe

from udibo.oauth2.identity.external import ExternalAuthFlow, microsoft_provider

microsoft = ExternalAuthFlow(
    provider=microsoft_provider(
        audience="common", client_id="demo-web", client_secret=token_urlsafe(32)
    )
)
assert microsoft.provider.uses_pkce and microsoft.provider.uses_nonce
print(microsoft.provider.id)
```

Keep both `openid` and `profile` if you customize scopes. Without `profile`,
Microsoft omits the object ID (`oid`) and sign-in fails. Use the Microsoft
connector for shared audiences because generic OpenID Connect rejects their
issuer template.

The subject is the lowercase directory and object ID pair `<tid>:<oid>`. It
remains stable when you replace an app registration, while Microsoft’s `sub`
changes.

**Microsoft email is always unverified.** `email_verified` stays false even
when `xms_edov` is true. A directory administrator can supply someone else’s
address. Domain verification does not prove control of that mailbox.

### Sign in with Apple

Your server signs a JWT with your Sign in with Apple private key.
The connector sends that JWT to Apple as `client_secret` when it
exchanges the authorization code. Keep the `.p8` key on your server.

Pass `apple_provider` the Team ID as `team_id`, the Key ID as `key_id`,
the Services ID as `client_id` and the key contents as `private_key`.

With the default `name` and `email` scopes, Apple uses `form_post`.
Pass the form body to `finish(params=..., transient=...)`. If Apple
returns a name on first authorization, read it from the form's `user`
field. The name is outside `ExternalProfile`. After the callback
succeeds, validate and save the name. Later sign-ins can omit it.

### Discord, and other plain OAuth 2.0 providers

`discord_provider` is ready to use. For another provider that has no OpenID
Connect, build one with `oauth2_provider` from its endpoints and a
`map_profile` function that turns its user-info answer into an
`OAuth2ProfileMapping`.

## The two routes

Each provider needs a start route and a callback route. The start route keeps
the transient in a sealed cookie and redirects; the callback route reads the
cookie back, clears it, and finishes.

```python no_run
from typing import cast

from udibo.oauth2.crypto import SealKey, seal_json, unseal_json
from udibo.oauth2.identity.external import (
    ExternalAuthFlow,
    ExternalProfile,
    StoredExternalAuthTransient,
    restore_external_auth_transient,
    stored_external_auth_transient,
)

CALLBACK = "https://example.com/auth/google/callback"
COOKIE_MAX_AGE_SECONDS = 10 * 60  # no longer than the flow lets an attempt take


async def start(flow: ExternalAuthFlow, key: SealKey) -> tuple[str, str]:
    """GET /auth/google: the provider URL to redirect to, and the cookie value."""
    started = await flow.start(redirect_uri=CALLBACK)
    cookie = seal_json(key, stored_external_auth_transient(started.transient))
    return started.url, cookie


async def callback(
    flow: ExternalAuthFlow, key: SealKey, cookie: str, query: str
) -> ExternalProfile:
    """GET /auth/google/callback. Clear the cookie before calling this."""
    stored = unseal_json(key, cookie)
    if not isinstance(stored, dict):
        raise PermissionError("no sign-in in progress")
    transient = restore_external_auth_transient(cast("StoredExternalAuthTransient", stored))
    return await flow.finish(params=query, transient=transient)
```

`finish` checks that the transient belongs to this provider and is younger
than ten minutes (`max_transient_age`), compares the callback's `state` in
constant time, rejects an `iss` that is not the provider's (RFC 9207), and
redeems the code with the PKCE verifier. `restore_external_auth_transient`
raises `ValueError` for a transient whose fields are missing or of the wrong
type.

## Keep the transient safe

The transient is not a credential, but it is the defense against someone
completing a sign-in in your user's browser, so treat its cookie like one:

- **Sealed.** `seal_json` encrypts and authenticates it under a key derived
  with `derive_seal_key` from a secret you keep in your secret manager.
- **`HttpOnly`, `Secure`, and scoped** to the callback path. Use
  `SameSite=Lax`: the provider redirects back with a top-level GET, which
  `Strict` would drop. Apple's callback is a cross-site `POST`, which `Lax`
  drops too, so its transient cookie needs `SameSite=None; Secure`; the
  other rules here still apply.
- **Short-lived,** with a `Max-Age` no longer than the flow's ten minutes.
- **One use.** Clear it at the top of the callback, before any branch can
  return.

## Resolve the profile to an account

`ExternalProfile` carries `provider`, `subject`, `email`, `email_verified`,
display fields, and the provider's `raw` claims. Two rules decide what to do
with it.

**Key identities by `(provider, subject)`, never by email.** `subject` is the
provider's stable id for the user. Email addresses change, get reassigned, and
from a provider you don't control are just a string it chose to send. Keep a
separate identities table with a unique constraint on `(provider, subject)`,
so one user can hold several sign-in methods.

**Treat `email_verified=False` as untrusted.** It is `True` only when the
provider positively said the address is verified.

That gives three cases:

1. The `(provider, subject)` pair is already in your identities table: sign
   in that user.
2. No identity, and no user with that email: create the user and the identity
   (if you allow sign-up this way).
3. No identity, but a user with that email exists: link automatically only
   when the provider verified the email **and** your user's email is
   verified. Otherwise refuse, and ask the user to sign in with their existing
   method and connect the provider from their account settings.

Linking on an unverified address, on either side, hands the account to anyone
who can make a provider claim the victim's email. Also notify the account
owner whenever a sign-in method is attached, and start user-initiated linking
from a same-origin `POST`, not a `GET`.

A resolved user has passed the first factor. Put them through your MFA gate
before the session starts (see
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

## Trust only configured providers

Configure providers in code or deployment settings. Never let a request
choose an issuer, a profile endpoint or the linking rule.

## When it goes wrong

Every failure is an `ExternalAuthError`. Its `code`, an
`ExternalAuthErrorCode`, says whose problem it is:

- `CONFIGURATION`: a deployment bug (bad issuer, failed discovery, a callback
  routed to the wrong provider's flow). Alert an operator; retrying won't
  help.
- `PROVIDER_ERROR`, `INVALID_CALLBACK`, `STATE_MISMATCH`,
  `TRANSIENT_EXPIRED`, `NONCE_MISMATCH`: this attempt failed. Log the message
  on the server and show the user one plain "something went wrong, try
  again".

Don't show the provider's error text to the user: a user pressing Cancel
(`access_denied`) and a wrong redirect registration both arrive as
`PROVIDER_ERROR`, and only one of them is the user's business.

## Before going live

- Register exact callback URLs with each provider.
- Seal the transient cookie, scope it to the callback, and clear it on use.
- Key identities by `(provider, subject)` under a unique constraint.
- Link accounts only on verified emails on both sides.
- Send external sign-ins through your MFA gate.
