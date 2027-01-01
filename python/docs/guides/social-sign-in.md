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
when `xms_edov` is true. Microsoft warns that tenant administrators, and sometimes users,
[can control the `email` claim](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation#validate-the-subject).
A verified domain does not prove control of that mailbox.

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

`discord_provider` uses fixed endpoints.
For another provider that has no OpenID
Connect, build one with `oauth2_provider` from its endpoints and a
`map_profile` function that turns its user-info answer into an
`OAuth2ProfileMapping`.

## Check the provider settings

Register the exact callback URL you pass to the connector, including the path
and trailing slash. Leave out any fragment. The connector refuses a callback URL
with a `#`, even at the very end. Write a hash inside a query value as `%23`.
Use separate development credentials. Keep secrets on the
server. Give each provider its own callback and bind single-use state to the
browser. Discord, Google, GitHub, Microsoft and generic OpenID Connect use S256 PKCE.

**[Google](https://developers.google.com/identity/openid-connect/openid-connect).**
In Google Cloud create a Web application OAuth client and add the authorized
redirect URI. Supply the client ID and secret. The preset discovers endpoints
from `https://accounts.google.com` and requests `openid email profile`. Key on
`sub`. For Workspace restrictions check the validated `hd` claim against your
allowlist. The email suffix and a login hint cannot establish membership.
[Google warns](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token)
that even a verified third-party address outside Gmail and Workspace may have
changed hands. Require fresh proof before linking such an address.

**[GitHub](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app).**
Open Settings → Developer settings → OAuth Apps → New OAuth App. Register
up to 10 callback URLs. Use the ID and secret with the
[authorization code flow](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps).
Keep `read:user` and `user:email`. The subject is the user ID, independent of
login changes. The preset prefers the primary [email](https://docs.github.com/en/rest/users/emails),
then a verified address, then the first available one. Only the chosen entry’s
verification counts. A public profile fallback is unverified. Email can be absent.

GitHub user tokens can expire after eight hours, and new GitHub apps can’t turn
that off from January 5, 2027. The preset reads the profile once during the
callback, then discards the access and refresh tokens, so sign-in never needs to
refresh them. Your app’s session has its own lifetime and doesn’t end when
GitHub’s token does.

GitHub.com rejects callback URLs with a fragment from February 1, 2027. If yours
has one, register the URL without it, then change the URL your app sends.

**[Apple](https://developer.apple.com/help/account/configure-app-capabilities/configure-sign-in-with-apple-for-the-web/).**
Associate a Services ID (web client ID) with a primary App ID enabled for
Sign in with Apple. Register the domain and HTTPS return URL. Apple excludes
localhost, IP addresses and fragments. Keep the Team ID, Key ID and
[one-time download](https://developer.apple.com/help/account/keys/create-a-private-key/)
of the `.p8` key on the server. The connector needs a P-256 key in PKCS#8
PEM form. Use a separate signing configuration per Services ID. The [ES256 client secret](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret)
goes in the token request body and lasts at most six months.
With `name` or `email`, accept a size-limited form POST. Read code and state
from the body, preserve duplicates and use a `Secure; HttpOnly; SameSite=None`
transaction cookie. Keep state and nonce checks enabled. Apple uses no PKCE
in this preset. Check a supplied callback `iss` against `https://appleid.apple.com`.
Validate and save the [first authorization’s name](https://developer.apple.com/documentation/signinwithapple/configuring-your-webpage-for-sign-in-with-apple)
from `user` after the callback succeeds. Later ID tokens cannot recover it.
[Apple relay addresses](https://developer.apple.com/news/?id=1ptvdtcm) can end in
`@private.icloud.com` or `@privaterelay.appleid.com`. Use the profile’s verification flag. Users can stop
forwarding. [Register sending domains](https://developer.apple.com/help/account/configure-app-capabilities/configure-private-email-relay-service/)
and authenticate mail with SPF or DKIM.

**[Discord](https://docs.discord.com/developers/topics/oauth2).**
Register the OAuth2 redirect in the Developer Portal and supply the client ID
and secret. The preset uses fixed endpoints and [GET /users/@me](https://docs.discord.com/developers/resources/user)
with `identify` for the stable user ID and `email` for an optional address
and its `verified` flag. Display names can change.

Use `discord_provider` from version 0.7.2 or later. Pass the complete callback
to the flow, including `iss`. The preset requires [Discord’s exact issuer](https://docs.discord.com/developers/topics/oauth2#issuer-identification)
`https://discord.com` before it exchanges the code. It binds the code to the
attempt with S256 PKCE. Keep codes out of logs and referrers.

**[Generic OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html).**
Configure a trusted HTTPS issuer, distinct provider ID, client ID and the
secret for a confidential client. Request `openid` and add `profile email`
as needed. Pin the exact [discovery issuer](https://openid.net/specs/openid-connect-discovery-1_0.html)
and share the discovery cache when rebuilding connectors. Never take endpoints
from request data. Reject insecure endpoints and redirects. Check callback
[`iss`](https://www.rfc-editor.org/rfc/rfc9207.html) before exchange and require it
when advertised. Require a signed ID token (RS256 or ES256) and verify it
against the issuer’s keys. Keep issuer, audience, authorized party, nonce and
time checks enabled. The default clock tolerance is 120 seconds. Keep the
`at_hash` check when the claim is present. Require the same `sub` in UserInfo and the
ID token. Never transfer verification to an address from another source.

**How the client secret is sent.** `oauth2_provider` puts the client ID and
secret in the token request body. For a provider that reads them only from an
HTTP Basic header, set `token_endpoint_auth_method="client_secret_basic"`.
`oidc_provider` starts from Basic and takes the same choice through
`token_endpoint_auth_method`, for a provider that accepts only the body. The
configuration is refused when the method has no secret to send.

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

### Try two callbacks

Pass profiles only from trusted connectors. Allow automatic linking only when
you trust the issuer to verify ownership of this particular mailbox.
Assign each issuer a permanent, unique provider ID. Disable automatic linking
for other sources, even when they report a verified email. Ignore raw flags.

A positive ID selects an account.
On `None`, stop and ask the owner to sign in the existing way. Never start a
session or attach a method on that path. Finish required MFA before sign-in.

The example starts with verified account 1 and unverified account 2.
A Microsoft address matching account 1 cannot select it. Two first sign-ins
without an email share new account 3. When the same identity later supplies
account 1’s address, its existing link still wins.

One shared lock protects both the lookup and the write in this single-process example.
In production, commit account creation and identity insertion in one
transaction with unique keys for the provider and subject pair and for
nonempty email addresses. On a conflict roll back and retry the whole lookup.
Use your account store’s email comparison rules. Never use an unverified
address for recovery.

Save as `accounts.py` and run `python accounts.py`.

```python
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Lock

from udibo.oauth2.identity.external import ExternalProfile

lock = Lock()
accounts = {"owner@example.org": (1, True), "pending@example.org": (2, False)}
links: dict[tuple[str, str], int] = {}
next_id = 3


def resolve(profile: ExternalProfile) -> int | None:
    global next_id
    key = (profile.provider, profile.subject)
    with lock:
        if key in links:
            return links[key]
        match = accounts.get(profile.email) if profile.email else None
        if match:
            user, verified = match
            if profile.email_verified is not True or not verified:
                return None
        else:
            user = next_id
            next_id += 1
            if profile.email:
                accounts[profile.email] = (user, profile.email_verified)
        links[key] = user
        return user


ms = ExternalProfile(
    provider="microsoft",
    subject="tenant:object",
    email="owner@example.org",
    raw={"xms_edov": True, "email_verified": True},
)
assert resolve(ms) is None
trusted = replace(ms, provider="google", email_verified=True, raw={})
assert resolve(replace(trusted, email="pending@example.org")) is None
assert resolve(trusted) == 1
assert resolve(ms) is None
new = replace(ms, email=None)
with ThreadPoolExecutor(2) as pool:
    assert list(pool.map(resolve, [new, new])) == [3, 3]
assert resolve(ms) == 3
assert resolve(replace(ms, subject="other")) is None
```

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
