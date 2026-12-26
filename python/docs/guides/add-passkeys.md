# Add passkeys

Passkeys (WebAuthn) let users sign in with a key their device holds,
unlocked by a fingerprint, face or PIN. They cannot be phished: the browser
signs only for the site the passkey was made for. `PasskeyService` runs the
registration and sign-in ceremonies over stores you own, and leaves sessions
and account policy to you.

This builds on [Add login over your database](add-login.md). Passkeys work as
the only sign-in, beside a password, or as a second factor. Everything here is
in `udibo.oauth2.identity.passkeys`.

## What the package decides for you

- Every passkey is discoverable, so the browser can offer it without a
  username first.
- Attestation is never requested. A statement an authenticator volunteers is
  ignored; you cannot learn the device make, and you don't need it.
- User verification (PIN or biometric) is asked for and reported, but not
  required, so a security key without a PIN still works as a second factor.
  `user_verification=PasskeyUserVerification.REQUIRED` refuses one that did
  not verify the user; use it when a passkey is the only factor.
- Each challenge is single use and expires after five minutes.
- At most 25 passkeys per user (`max_passkeys_per_user`).

## How the pieces fit

| Piece                   | Who writes it | What it does                                                        |
| ----------------------- | ------------- | ------------------------------------------------------------------- |
| `PasskeyRelyingParty`   | You           | Your RP ID and the origins a response may come from                 |
| `PasskeyStore`          | You           | Keeps each user's passkeys                                          |
| `PasskeyChallengeStore` | You           | Holds each ceremony's challenge until it finishes                   |
| `PasskeyService`        | The package   | Builds the browser options, verifies responses, records each use    |
| Browser code            | You           | Calls `navigator.credentials.create()` and `.get()` with the options |

## Choose the relying party

The RP ID is the host your passkeys are bound to, such as `example.com` or
`login.example.com`. It is permanent: changing it orphans every passkey.
Configure it, never read it from a request's `Host` header. List every
origin your sign-in pages run on; a response from any other origin is
refused, and that check is what stops phishing.

```python
from udibo.oauth2.identity.passkeys import PasskeyRelyingParty

relying_party = PasskeyRelyingParty(
    id="example.com", name="Example", origins=("https://example.com",)
)
```

An RP ID of `example.com` lets passkeys work on its subdomains too; list each
subdomain's origin. A ceremony inside an iframe on another site is refused
unless you name that site in `top_origins`.

To sign in on a domain outside the RP ID, such as a customer's own domain,
list its origin in `related_origins` and serve the same origins in the `origins` array of
`https://{rpId}/.well-known/webauthn`. Browsers fetch that file before they
allow the ceremony, and a related origin must still be https (or http on
`localhost` or a `*.localhost` host).

## Implement the stores

`MemoryPasskeyStore` and `MemoryPasskeyChallengeStore` are for development
and tests. For production, implement `PasskeyStore` over your database and
`PasskeyChallengeStore` over a store with expiry, such as Redis. The guards
that must be atomic:

- `add_passkey` inserts only if the credential id is new and the user is
  under the limit, in one statement or transaction.
- `record_use` updates the sign count only while it still equals the count
  the service read, and answers `False` when the passkey is gone, so a
  removed passkey cannot finish one last sign-in.
- `PasskeyChallengeStore.take` removes and returns the challenge in one
  step (`GETDEL`), so a challenge is spent once.

Prove them with `PasskeyStoreContract` and `PasskeyChallengeStoreContract`
from `udibo.oauth2.testing.contract`.

## Register and sign in

Each ceremony has a start and a finish. The start answers `options` for the
browser and a `ceremony_id`; keep the id bound to the browser (an `HttpOnly`
cookie or your server session) and pass it to the finish. The options are
dicts in the WebAuthn JSON shape, so send them to the browser as JSON, and
pass the browser's answer back parsed from JSON.

This example plays the browser with `TestPasskeyAuthenticator` from
`udibo.oauth2.testing`, so it runs as written:

```python
import asyncio

from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    PasskeyRegistered,
    PasskeyRelyingParty,
    PasskeyService,
    PasskeyUser,
    PasskeyVerified,
)
from udibo.oauth2.testing import TestPasskeyAuthenticator


async def main() -> None:
    relying_party = PasskeyRelyingParty(
        id="example.com", name="Example", origins=("https://example.com",)
    )
    passkeys = PasskeyService(store=MemoryPasskeyStore(), challenges=MemoryPasskeyChallengeStore())
    browser = TestPasskeyAuthenticator(origin="https://example.com")

    # Registration, for a user who is signed in. The user id becomes the
    # WebAuthn user handle: keep personal data out of it.
    user = PasskeyUser(id="user-1", name="ada@example.com", display_name="Ada")
    started = await passkeys.start_registration(relying_party=relying_party, user=user)
    # Send `started.options` to the browser for navigator.credentials.create().
    response = browser.register(started.options)
    registered = await passkeys.finish_registration(
        relying_party=relying_party,
        ceremony_id=started.ceremony_id,
        user_id="user-1",
        response=response,
        name="Laptop",
    )
    assert isinstance(registered, PasskeyRegistered)

    # Sign-in, with no username: the browser offers the passkeys it holds.
    signing_in = await passkeys.start_authentication(relying_party=relying_party)
    # Send `signing_in.options` to the browser for navigator.credentials.get().
    answer = browser.authenticate(signing_in.options)
    verified = await passkeys.finish_authentication(
        relying_party=relying_party,
        ceremony_id=signing_in.ceremony_id,
        response=answer,
        rate_limit_key="203.0.113.7",
    )
    if not isinstance(verified, PasskeyVerified):
        raise RuntimeError("tell the person only that the passkey did not work")
    assert verified.user_id == "user-1"
    # Check the account is still active and apply your MFA policy, then start
    # the session for `verified.user_id`.


asyncio.run(main())
```

Call `start_registration` only for a user who has just proved who they are:
right after sign-up, or behind a fresh sign-in. Adding a passkey to a
hijacked session gives the attacker a permanent way in.

`finish_authentication` never starts a session. Like a password, a verified
passkey only tells you who this is; the account checks, the MFA gate and the
session are yours. On a refusal (`PasskeyRejected`), say only that the
passkey did not work; its `reason` is for your logs.

Throttle anonymous sign-ins with `rate_limiter` on the service and a key per
client (`rate_limit_key`, such as the client's IP address). Credential ids
are never used as keys, since anyone can make one up.

### Autofill

With a discoverable passkey, the browser can offer it in the username field's
autofill. Start an authentication with no user when the sign-in page loads,
and call `navigator.credentials.get()` with `mediation: "conditional"` and
the options; add `autocomplete="username webauthn"` to the field. The finish
is the same call as above.

## Choose the signature algorithms

The default is Ed25519, ES256 and RS256, which every current authenticator
supports. `algorithms` lets you change the list, for example to put the
post-quantum ML-DSA algorithms first as authenticators adopt them:

```python no_run
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    PasskeyAlgorithm,
    PasskeyService,
)

passkeys = PasskeyService(
    store=MemoryPasskeyStore(),
    challenges=MemoryPasskeyChallengeStore(),
    algorithms=(
        PasskeyAlgorithm.ML_DSA_65,
        PasskeyAlgorithm.EDDSA,
        PasskeyAlgorithm.ES256,
        PasskeyAlgorithm.RS256,
    ),
)
```

Removing an algorithm locks out users whose passkeys use it, so only add to
the list once passkeys exist. The service checks when it is built that the
backend used by `cryptography` can verify every algorithm listed. For ML-DSA,
use a build with ML-DSA support. [cryptography 48](https://cryptography.io/en/latest/changelog/#v48-0-0)
supports ML-DSA with OpenSSL 3.5 or later, AWS-LC and BoringSSL.

## Use a passkey as the second factor

After the first factor, start the authentication for that user and finish it
with `user_id`: only that user's passkeys are offered, and a passkey of
anyone else is refused.

<!-- prelude
from typing import Any, cast
from udibo.oauth2.identity.passkeys import PasskeyRelyingParty, PasskeyService
passkeys = cast("PasskeyService", None)
relying_party = cast("PasskeyRelyingParty", None)
async def ask_the_browser(options: object) -> dict[str, Any]: ...
-->
```python no_run
from udibo.oauth2.identity.passkeys import PasskeyVerified


async def second_factor(user_id: str) -> bool:
    """`user_id` comes from the pending sign-in, after the password checked out."""
    started = await passkeys.start_authentication(relying_party=relying_party, user_id=user_id)
    response = await ask_the_browser(started.options)
    verified = await passkeys.finish_authentication(
        relying_party=relying_party,
        ceremony_id=started.ceremony_id,
        response=response,
        user_id=user_id,
    )
    return isinstance(verified, PasskeyVerified)
```

`start_authentication` with a user raises `passkey_not_registered` when the
user has no passkey, so check `list_passkeys` first and offer another factor.
The pending sign-in rules from
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path) apply: no
session until the second factor passes.

## Manage passkeys

`list_passkeys`, `rename_passkey` and `remove_passkey` back a "your passkeys"
page; each takes the signed-in user's id and refuses a passkey that isn't
theirs. Put removal behind a fresh sign-in, and refuse it yourself when it
would leave the account with no way to sign in. Show each passkey's `name`,
`created_at` and `last_used_at`; `backed_up` says whether it syncs between
devices.

## Say how the user signed in

Report the passkey in the token's authentication context: `amr` of
`PASSKEY_AMR` (`"pop"`, proof of possession), plus `"mfa"` when
`user_verified` is true or the passkey followed a factor of another kind. A
user-verified passkey is multi-factor on its own; one without verification
proves possession only. Don't claim `"hwk"`: without attestation you cannot
tell a hardware-bound key from a synced one. Set it on the `AuthenticatedUser`
your `authenticate_user` returns, as
[Add MFA](add-mfa.md#say-how-the-user-signed-in) describes.

## Test it

`TestPasskeyAuthenticator` from `udibo.oauth2.testing` creates real keys and
signs real responses, as above, so route tests can register and sign in
without a browser. It can also pretend to be a non-verifying key
(`user_verified=False`), a device-bound key (`synced=False`), or a key on
another origin (`origin=` on `register` and `authenticate`), to test
refusals.
