# Add MFA

Add a second factor to an app that hosts its own sign-in: authenticator-app
codes (TOTP, RFC 6238) and single-use recovery codes. `MfaService` runs
enrollment and verification over a store you own; your sign-in flow decides
when to ask for a code.

This builds on [Add login over your database](add-login.md). For passkeys as
a second factor, see [Add passkeys](add-passkeys.md#use-a-passkey-as-the-second-factor).

## How the pieces fit

| Piece             | Who writes it | What it does                                                         |
| ----------------- | ------------- | -------------------------------------------------------------------- |
| `MfaStore`        | You           | Keeps each user's TOTP secret, replay guard and recovery-code hashes |
| `MfaService`      | The package   | Enrollment, verification, replay refusal, recovery codes, throttling |
| A pending sign-in | You           | Holds "passed the password, owes a code" between two requests        |
| Your session      | You           | Starts only after the code verifies                                  |

Everything here is in `udibo.oauth2.identity.mfa`.

## Implement `MfaStore`

`MemoryMfaStore` is the in-memory store for development and tests. For
production, implement `MfaStore` over your database. Three methods are the
design's concurrency guards and must be single atomic statements, never a
read followed by a write:

- `activate_totp` promotes the pending secret only if it is still the one
  being confirmed, so two enrollments racing each other cannot mix.
- `advance_last_step` stores a code's time step only if it is newer than the
  stored one (`UPDATE ... SET last_step = $2 WHERE user_id = $1 AND last_step < $2`),
  which is what refuses a replayed code.
- `consume_recovery_hash` deletes one hash and answers whether it existed
  (`DELETE ... RETURNING`), so a recovery code works once even when two
  requests race.

Each answers `True` only for a write that happened; any other value counts as
refused. TOTP secrets are symmetric keys: encrypt them at rest. Prove your
store with `MfaStoreContract` from `udibo.oauth2.testing.contract` (see
[Test your integration](testing.md#check-your-own-stores)).

## Build the service

```python
from datetime import timedelta

from udibo.oauth2.identity import DefaultRateLimiter, MemoryRateLimitStore
from udibo.oauth2.identity.mfa import MemoryMfaStore, MfaService

mfa = MfaService(
    store=MemoryMfaStore(),
    rate_limiter=DefaultRateLimiter(
        store=MemoryRateLimitStore(), limit=5, window=timedelta(minutes=5)
    ),
)
```

A six-digit code has a million values, so the service always throttles
guesses per user. Without `rate_limiter` it counts 10 per user per 15
minutes in its own process memory. The limiter counts confirmation attempts
and verifications together. Use a store shared by every instance in
production.

## Enroll: start, then confirm

Enrollment takes two requests. `start_enrollment` stores a pending secret and
answers what the enrollment screen shows: an `otpauth://` URI to render as a
QR code, and the secret as text for manual entry. The pending secret does
nothing until `confirm_enrollment` sees a correct code from it, which proves
the user's app has it. Confirmation activates the secret and answers the
recovery codes, which you show exactly once; only their hashes are stored.

```python
import asyncio
from datetime import UTC, datetime

from udibo.oauth2.identity.mfa import (
    MemoryMfaStore,
    MfaRejected,
    MfaService,
    generate_totp_code,
)


async def main() -> None:
    mfa = MfaService(store=MemoryMfaStore())

    # Request 1: the enrollment screen.
    start = await mfa.start_enrollment(
        "user-1", issuer="Example", account_name="ada@example.com"
    )
    qr_code_text = start.otpauth_uri.expose()
    assert qr_code_text.startswith("otpauth://totp/Example:")

    # The user's authenticator app computes this from the QR code.
    code = generate_totp_code(start.base32, at=datetime.now(UTC))

    # Request 2: the user types the code to confirm.
    confirmed = await mfa.confirm_enrollment("user-1", code)
    if confirmed is None:
        raise RuntimeError("wrong code: ask again")
    assert len(confirmed.recovery_codes) == 10

    # The same code cannot be used twice.
    replayed = await mfa.verify("user-1", code)
    assert isinstance(replayed, MfaRejected)


asyncio.run(main())
```

`enrollment_status` answers `MfaEnrollmentStatus.NONE`, `PENDING` or
`ACTIVE`; when it is `PENDING`, show the same QR code again rather than
minting a new secret. `start_enrollment` raises `mfa_already_enrolled` while
a confirmed secret exists: replacing one takes `disable` first, behind a
fresh sign-in.

## The challenge: one gate for every sign-in path

`verify` is the whole challenge API. The work is where you call it:

**Put the gate before the session, not after it.** After the password (or a
sign-in link, a code, or an external provider) the user has passed the first
factor but is not signed in. Hold that state in a short-lived, single-use
pending sign-in, such as a sealed `HttpOnly` cookie scoped to the challenge
path with a server-side expiry, and start the session only after `verify`
succeeds. A session that exists before the code is a session an attacker can
use.

```python no_run
import time
from typing import cast

from udibo.oauth2.crypto import SealKey, seal_json, unseal_json
from udibo.oauth2.identity.mfa import MfaService, MfaVerified

PENDING_FOR_SECONDS = 5 * 60


def begin_challenge(key: SealKey, user_id: str) -> str:
    """After the first factor: the value of the pending sign-in cookie."""
    return seal_json(key, {"user_id": user_id, "expires_at": time.time() + PENDING_FOR_SECONDS})


async def finish_challenge(mfa: MfaService, key: SealKey, cookie: str, code: str) -> str | None:
    """The challenge form's handler: the user to start a session for, or None."""
    pending = unseal_json(key, cookie)
    if not isinstance(pending, dict):
        return None
    fields = cast("dict[str, object]", pending)
    user_id, expires_at = fields.get("user_id"), fields.get("expires_at")
    if not isinstance(user_id, str) or not isinstance(expires_at, (int, float)):
        return None
    if expires_at < time.time():
        return None
    # Look the user up again here: an account disabled since the first
    # factor must not finish signing in.
    verified = await mfa.verify(user_id, code)
    return user_id if isinstance(verified, MfaVerified) else None
```

Derive the key once with `derive_seal_key`, clear the pending cookie when the
challenge succeeds, and protect the form with the same CSRF defense as your
other forms.

**Send every sign-in method through the same gate.** Password sign-in, email
codes and links, passkeys used as a first factor and external providers all
end with "this is user X". Each must ask `await mfa.is_enrolled(user_id)`
before it starts a session. A second factor that only the password form
enforces is one an attacker routes around with "email me a link". With
`IdentityRoutes`, put the check in `on_authenticated`.

## TOTP versus recovery codes

`verify(user_id, code)` tries the code as TOTP first, then as a recovery
code. When your form knows which one the user is entering, say so with
`method=`: `MfaMethod.TOTP` on the authenticator field means a mistyped entry
can never burn a recovery code, and the "use a recovery code" screen passes
`MfaMethod.RECOVERY`.

A recovery code works once. `MfaVerified.remaining_recovery_codes` reports
how many are left after one is used; when it runs low, suggest a new set.
`regenerate_recovery_codes` replaces the whole set, so every earlier code
stops working.

An `MfaRejected` with reason `MfaVerifyFailureReason.REPLAYED` was a correct
code for a time step already used: an intercepted code or a double
submission. The `mfa.verify.failed` event carries the reason, so alert on it
apart from typos.

## Step-up for the dangerous routes

Disabling MFA and regenerating recovery codes are what an account takeover
wants most. Ask for fresh proof in front of both. Either check how long ago
the session signed in with
`udibo.oauth2.identity.session.is_recently_authenticated`, or collect a
password or code in the same request as the action, which is stricter.
Throttle step-up on the same limiter the challenge uses.

## How MFA interacts with reset and lockout

- **A password reset does not remove MFA.** The second factor still applies
  at the next sign-in, so someone with access to the user's mailbox cannot
  reset their way past it.
- **A wrong code never locks the account.** Lockout counts wrong passwords;
  MFA failures are throttled per user instead, so nobody can lock a victim out
  by typing bad codes.
- **Losing both factors needs a support path.** The package has no "email me
  past MFA" flow on purpose, since that reduces MFA to owning the mailbox.
  Build an identity-checked support process that calls `disable`, and audit
  the `mfa.disabled` event.

## Say how the user signed in

Tell the authorization server which methods the sign-in used, so ID tokens
and access tokens carry them: set `authentication_context` on the
`AuthenticatedUser` your `authenticate_user` returns, with `amr` such as
`("pwd", "otp")` (RFC 8176) and the `auth_time` of the sign-in. An API can
then require a second factor for sensitive routes.

## Before going live

- Encrypt TOTP secrets at rest, and run `MfaStoreContract` against your
  store.
- Throttle verification with a limiter shared by every instance.
- Gate session creation behind the challenge on every sign-in path.
- Put `disable` and `regenerate_recovery_codes` behind step-up.
- Show recovery codes once, and never log them.
