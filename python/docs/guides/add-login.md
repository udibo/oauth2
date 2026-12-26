# Add login over your database

When you host your own authorization server, its `/authorize` endpoint needs
somewhere for users to sign in. `udibo.oauth2.identity` supplies that flow:
sign-up, password sign-in, password reset, email verification and account
unlock, over a user table you already have. You keep your users, your pages
and your sessions.

This guide builds the password flows. MFA, passkeys, email codes and sign-in
links, external providers and imported password hashes add to the same
service; each has its own guide, listed at the end.

```sh
pip install "udibo-oauth2[identity]"
```

## How the pieces fit

| Piece                | Who writes it | What it does                                                          |
| -------------------- | ------------- | --------------------------------------------------------------------- |
| `IdentityUserStore`  | You           | Reads and writes users and password credentials in your database      |
| `IdentityService`    | The package   | Runs each flow: hashing, timing, throttling, single-use links, events |
| `TokenFlowService`   | The package   | Mints the single-use reset and verification links, stored hashed      |
| `DeliveryHooks`      | You           | Sends the links: SMTP, SES, or whatever you use                       |
| `IdentityRoutes`     | The package   | Optional routes for the password flows                                |
| Your session         | You           | Starts after a successful sign-in; the package never sets cookies     |
| `authenticate_user`  | You           | Tells `/authorize` who is signed in, from your session                |

The service never decides how you keep a session. A successful sign-in
returns your user, and your code signs them in however your app already does.

## Implement `IdentityUserStore` over your database

The store is the one piece with real obligations. Each method's docstring
says exactly what it must guarantee; the three that matter most are:

- `replace_credential` is a compare-and-set. Sign-in uses it to rehash a
  password under a newer work factor without overwriting a reset that
  happened at the same moment, so compare and write in one statement
  (`UPDATE ... WHERE id = $1 AND hash = $2 AND salt = $3 AND params IS NOT
  DISTINCT FROM $4`, since `params` is empty for some credentials).
- `reset_credential` replaces the credential, drops any imported hash and
  revokes the user's sessions in one transaction, and answers how many
  sessions it revoked.
- `mark_email_verified` updates only while the address still matches
  (`WHERE id = $1 AND email = $2`), so a link mailed to an old address cannot
  verify a new one.

Your user type needs only an `id` attribute. Normalize emails and usernames
the same way when you write and when you look up. Validate the sign-up form's
own fields in your handler before calling the service; the store raises only
`IdentityError(IdentityErrorCode.IDENTIFIER_TAKEN)` or a failure. This store
keeps rows in memory to stay self-contained; the comments say what the
database version does.

Save this store as `accounts.py`.

```python
import secrets
from collections.abc import Mapping
from dataclasses import dataclass

from udibo.oauth2.identity import (
    IdentityError,
    IdentityErrorCode,
    PasswordCredential,
    ReplaceCredentialBinding,
)


@dataclass(frozen=True)
class AppUser:
    id: str
    email: str


@dataclass
class Row:
    user: AppUser
    credential: PasswordCredential | None
    legacy_hash: str | None = None
    email_verified: bool = False


def normalize(email: str) -> str:
    return email.strip().lower()


class Users:
    def __init__(self) -> None:
        self.rows: dict[str, Row] = {}

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> AppUser:
        email = normalize(str(profile["email"]))
        # A unique index on the email column, in the database.
        if any(row.user.email == email for row in self.rows.values()):
            raise IdentityError(IdentityErrorCode.IDENTIFIER_TAKEN)
        user = AppUser(id=secrets.token_urlsafe(16), email=email)
        self.rows[user.id] = Row(user=user, credential=credential)
        return user

    async def find_by_identifier(self, identifier: str, /) -> AppUser | None:
        return await self.find_by_email(identifier)

    async def find_by_email(self, email: str, /) -> AppUser | None:
        email = normalize(email)
        return next((r.user for r in self.rows.values() if r.user.email == email), None)

    async def email_of(self, user: AppUser, /) -> str | None:
        row = self.rows.get(user.id)
        return row.user.email if row else None

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        # Read the primary, never a replica: sign-in re-reads after a lost
        # compare-and-set.
        row = self.rows.get(user_id)
        return row.credential if row else None

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        if row := self.rows.get(user_id):
            row.credential = credential

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        # One transaction: the credential, any imported hash, and
        # `DELETE FROM sessions WHERE user_id = $1`, answering the row count.
        if row := self.rows.get(user_id):
            row.credential, row.legacy_hash = credential, None
        return 0

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        # One UPDATE whose WHERE clause compares every credential field.
        row = self.rows.get(user_id)
        if row is None or row.credential != expected:
            return False
        if binding and binding.legacy_credential is not None:
            if row.legacy_hash != binding.legacy_credential:
                return False
        row.credential = credential
        return True

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        row = self.rows.get(user_id)
        if row and (email is None or normalize(email) == row.user.email):
            row.email_verified = True

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        row = self.rows.get(user_id)
        return row.legacy_hash if row else None

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        if row := self.rows.get(user_id):
            row.legacy_hash = None
```

`find_by_identifier` is what the sign-in form's identifier goes to; accept a
username or phone number there too if your users sign in with one.
`udibo.oauth2.identity.identifier` classifies an input as an email, username
or phone number for you.

Prove your store with `IdentityUserStoreContract` from
`udibo.oauth2.testing.contract` before you rely on it. It runs the races
above against your database; see [Test your integration](testing.md) for
writing the test class.

## Build the service

`IdentityService` takes your store and keyword options. Every failed sign-in
is held to a floor (250 ms by default) so a wrong password and an unknown
account take the same time.

Append this to `accounts.py` after creating `users = Users()`.

<!-- prelude
from typing import Any, cast
from udibo.oauth2.identity import IdentityUserStore
users = cast("IdentityUserStore[Any]", None)
-->
```python no_run
from udibo.oauth2.identity import (
    DeliveryHooks,
    DeliveryMessage,
    IdentityService,
    MemoryTokenFlowStore,
    PasswordPolicy,
    TokenFlowService,
)


async def send(message: DeliveryMessage) -> None:
    # Hand the message to your mailer. `url` already carries the token.
    print(f"mail {message.to} a link that expires at {message.expires_at}")


identity = IdentityService(
    users=users,
    # Swap the memory store for one over your database in production.
    tokens=TokenFlowService(store=MemoryTokenFlowStore()),
    delivery=DeliveryHooks(
        send_password_reset=send,
        send_email_verification=send,
        send_account_unlock=send,
    ),
    base_url="https://auth.example.com",
    password_policy=PasswordPolicy(min_length=12),
)
```

`base_url` is where links point: a reset link is
`https://auth.example.com/reset-password?token=...`, and the other flows use
`/verify-email` and `/unlock-account` (the defaults of `build_reset_url`,
`build_verification_url` and the other `build_*_url` functions in
`udibo.oauth2.identity.delivery`). Your pages at those paths read the token and call the service.

`TokenFlowService` stores only a SHA-256 of each link's token, so a leaked
table cannot be replayed. Implement `TokenFlowStore` over your database for
production; its contract suite is `TokenFlowStoreContract`.

## Sign up, sign in and reset

The service methods are the API; the routes in the next section only call
them.

For a separate local test, copy just the first block of `accounts.py` into `check_login.py` and append this test. The outbox is for tests only.

<!-- prelude
from collections.abc import Mapping
from dataclasses import dataclass
from udibo.oauth2.identity import PasswordCredential, ReplaceCredentialBinding
@dataclass(frozen=True)
class AppUser:
    id: str
    email: str
class Users:
    def __init__(self) -> None:
        self.rows: dict[str, tuple[AppUser, PasswordCredential]] = {}
    async def create(self, profile: Mapping[str, object], credential: PasswordCredential, /) -> AppUser:
        user = AppUser(id=str(profile["email"]), email=str(profile["email"]))
        self.rows[user.id] = (user, credential)
        return user
    async def find_by_identifier(self, identifier: str, /) -> AppUser | None:
        return await self.find_by_email(identifier)
    async def find_by_email(self, email: str, /) -> AppUser | None:
        row = self.rows.get(email)
        return row[0] if row else None
    async def email_of(self, user: AppUser, /) -> str | None:
        return user.email
    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        row = self.rows.get(user_id)
        return row[1] if row else None
    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        self.rows[user_id] = (self.rows[user_id][0], credential)
    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        await self.set_credential(user_id, credential)
        return 0
    async def replace_credential(self, user_id: str, expected: PasswordCredential | None, credential: PasswordCredential, binding: ReplaceCredentialBinding | None = None, /) -> bool:
        row = self.rows.get(user_id)
        if row is None or row[1] != expected:
            return False
        self.rows[user_id] = (row[0], credential)
        return True
    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        return None
    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        return None
    async def clear_legacy_credential(self, user_id: str, /) -> None:
        return None
-->
```python
import asyncio

from udibo.oauth2.identity import (
    DeliveryHooks,
    EmailVerified,
    IdentityService,
    MemoryTokenFlowStore,
    TokenFlowService,
)


from udibo.oauth2.identity import DeliveryMessage

outbox: list[str] = []


async def send(message: DeliveryMessage) -> None:
    outbox.append(message.token.expose())


def last_mailed_token() -> str:
    return outbox.pop()


async def main() -> None:
    identity = IdentityService(
        users=Users(),
        tokens=TokenFlowService(store=MemoryTokenFlowStore()),
        delivery=DeliveryHooks(send_password_reset=send, send_email_verification=send),
        base_url="https://auth.example.com",
    )
    user = await identity.sign_up(
        password="a long passphrase", profile={"email": "ada@example.com"}
    )

    # The user on success; None for an unknown account, a wrong password or a
    # locked account, without saying which.
    signed_in = await identity.sign_in(identifier="ada@example.com", password="a long passphrase")
    assert signed_in == user

    # Mails a verification link to `email` for `user_id`. Call it only right
    # after sign-up or from a signed-in "resend" action.
    await identity.request_email_verification(user_id=user.id, email=user.email)
    # The verify page passes the link's token and the signed-in user's id.
    verified = await identity.verify_email(last_mailed_token(), session_user_id=user.id)
    assert isinstance(verified, EmailVerified)

    await identity.request_password_reset("ada@example.com")
    # The reset page passes the token and the new password. It answers the
    # user's id, or None for an unknown, expired or spent link.
    reset = await identity.reset_password(
        token=last_mailed_token(), password="another long passphrase"
    )
    assert reset == user.id


asyncio.run(main())
```

A few rules the service enforces so your pages don't have to:

- Sign-up checks the password policy before the store sees the profile, and
  raises `IdentityError` with code `weak_password`.
- A wrong password, an unknown email and a locked account all answer `None`,
  held to the same floor.
- A password reset spends the link before it changes the password, voids
  outstanding sign-in links and codes, revokes the user's sessions and clears
  any lockout.
- A request for a password reset link (and, in
  [Passwordless sign-in](passwordless.md), a sign-in link or code) answers
  the same whether or not the address has an account, and a failed send is
  reported only through events, so the form does not reveal who has an
  account. Verification and unlock requests take a `user_id` and mail the
  address you pass, so call them only for a user you already know.

Errors are `IdentityError` with a stable `code` (`weak_password`,
`identifier_taken`, `rate_limited`, ...); `identity_error_status(code)` gives
the HTTP status each is conventionally answered with, so a front end can
switch on the code.

## Mount the routes

`IdentityRoutes` serves the five password routes as `POST` endpoints:
`/signup`, `/signin`, `/password/reset-request`, `/password/reset` and
`/email/verify`. Bodies are JSON or forms; answers are `{"ok": true}` or
`{"error": code}`. Starting the session stays in your `on_authenticated`
hook, and the routes refuse form posts a browser reports as cross-site.

In `accounts.py`, install `pip install fastapi`, add `from fastapi import FastAPI` and create `site = FastAPI()` before appending these routes.

<!-- prelude
from typing import Any, cast
from fastapi import FastAPI
from udibo.oauth2.identity import IdentityService
identity = cast("IdentityService[Any]", None)
site = FastAPI()
-->
```python no_run
from typing import Any

from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.routes import IdentityAction, IdentityRoutes


async def signed_in(request: Request, user: Any, action: IdentityAction, /) -> Response:
    # Start your session for the user here, then send them on: back to the
    # authorize URL when the sign-in started there.
    return Response(status=303, headers=(("location", "/"),))


async def session_user_id(request: Request, /) -> str | None:
    # The signed-in user's id from your session, for /email/verify.
    return None


routes = IdentityRoutes(
    identity, on_authenticated=signed_in, session_user_id=session_user_id, prefix="/auth"
)
app = routes.asgi(site)  # the routes under /auth, every other request to site
```

With Django use `identity_urls(routes)`, and with Flask
`identity_blueprint(routes)`. Rotate the session id when a user signs in, and
end their sessions after a password reset: implement
`RevocableSessionService` over your session store and pass it as
`sessions=...` to the service. In your own change-password view, call its
`revoke_others(user_id, current_session_id)` after the change.

## Connect it to `/authorize`

The authorization server asks your `authenticate_user` coroutine who is
signed in. Read your session there; when nobody is, redirect to your sign-in
page with the authorize URL as `return_to`, and after sign-in send the
browser back to it (check it with `udibo.oauth2.url.safe_return_to` first).
[Host an authorization server](host-an-authorization-server.md#sign-users-in-for-authorize)
has the coroutine. Set `reauthenticated` and `authentication_context` on
`AuthenticatedUser` when the user signed in for this request, so the server
can honor `prompt=login` and `max_age`.

## Slow down guessing

Four layers protect sign-in, and each is an option of the service. None is on
by default: a service built without `rate_limiter` (or
`rate_limiters.sign_in`) and `lockout` puts no limit on password guesses.
Configure both before sign-in is reachable from the internet.

In `accounts.py`, replace the service setup after `users = Users()` with this throttled version.

<!-- prelude
from typing import Any, cast
from udibo.oauth2.identity import IdentityUserStore
users = cast("IdentityUserStore[Any]", None)
-->
```python no_run
from datetime import timedelta

from udibo.oauth2.identity import (
    DefaultAccountLockout,
    DefaultRateLimiter,
    IdentityService,
    MemoryLockoutStore,
    MemoryRateLimitStore,
    PasswordPolicy,
    ProtectionMode,
)
from udibo.oauth2.identity.hibp import breached_password_validator

identity = IdentityService(
    users=users,
    # Refuse passwords seen in breaches. Only five characters of the
    # password's SHA-1 leave the process.
    password_policy=PasswordPolicy(min_length=12, validators=(breached_password_validator(),)),
    # At most ten attempts per key per fifteen minutes, for sign-in and as the
    # default for every other flow.
    rate_limiter=DefaultRateLimiter(
        store=MemoryRateLimitStore(), limit=10, window=timedelta(minutes=15)
    ),
    # Lock an account for fifteen minutes after five wrong passwords.
    lockout=DefaultAccountLockout(
        store=MemoryLockoutStore(), max_attempts=5, lock_duration=timedelta(minutes=15)
    ),
    # Watch the events before refusing anyone.
    protection_mode=ProtectionMode.LOG_ONLY,
)
```

- **Rate limits** count attempts per identifier and raise `rate_limited`
  with a retry delay. Password sign-in is not throttled unless you pass
  `rate_limiter` (or `rate_limiters.sign_in`); the mailed flows fall back to
  an in-memory limit of 10 per key per 15 minutes. `rate_limiters` sets a
  separate limiter per flow (sign in, reset, verification, unlock, links,
  codes).
- **Lockout** counts wrong passwords per account. A locked account answers
  like a wrong password and emits a `lockout` event; nothing is mailed by
  itself. To offer an unlock link, call `request_account_unlock` with the
  user's id and the address `email_of` returns (from the event, for
  example), with `send_account_unlock` set; `unlock_account` redeems it. A
  password reset also clears the lockout.
- **`ProtectionMode.LOG_ONLY`** lets attempts through and emits the events,
  so you can see what the thresholds would catch before you enforce them.
- **CAPTCHA** belongs at the route, before the service runs: implement
  `CaptchaProvider` for Turnstile, hCaptcha or reCAPTCHA and check it in your
  view. It never replaces the layers above.

The breached-password check fails open by default: when the range API cannot
be reached, the password is accepted. Pass `fail_open=False` to refuse
instead. Use stores shared by every instance (Redis or your database) for the
rate limit and lockout counters in production; the memory stores count per
process.

## Watch it: events

Pass an `IdentityEventHook` as `on_event=...` to receive an `IdentityEvent`
after each significant step: sign-up, sign-in failures with their reason,
lockouts, resets, link and code requests, and failed deliveries. Send them to your audit log or
metrics. Events never carry passwords or tokens.

## Before going live

- Replace every memory store (token flow, rate limit, lockout) with one
  shared by all instances, and run each one's contract suite.
- Keep the failed-sign-in floor; never pass a no-op `sleep` outside tests.
- Serve every page over HTTPS, and set your session cookie `Secure`,
  `HttpOnly` and `SameSite=Lax` or stricter.
- Turn `protection_mode` back to `ProtectionMode.ENFORCE` once the thresholds
  look right.
- Read the [deployment checklist](../../../docs/hardening-checklist.md).

## Next

- [Add MFA](add-mfa.md): TOTP and recovery codes.
- [Add passkeys](add-passkeys.md): WebAuthn as a first or second factor.
- [Passwordless sign-in](passwordless.md): email codes and sign-in links.
- [External sign-in](social-sign-in.md): Google, Apple, Microsoft, GitHub or any OpenID
  provider.
- [Migrate passwords](migrate-passwords.md): sign users in with hashes from
  your previous system.
