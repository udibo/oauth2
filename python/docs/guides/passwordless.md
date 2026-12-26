# Passwordless sign-in

Let users sign in with their email address alone: you mail them a link to
click, or a short code to type. Both are methods on the same
`IdentityService` as password sign-in, so the store and delivery setup from
[Add login over your database](add-login.md) carry over.

## Which one, and when

| | Sign-in link | Email code |
| --- | --- | --- |
| The user | Clicks a link in the email | Types six digits from the email |
| Works when the email opens on another device | No, when you bind it to the browser (recommended) | Yes |
| Guessable online | No: 32 random bytes | Yes, so every code has five tries and then dies |
| Default lifetime | 15 minutes (`IdentityTtl.sign_in_link`) | 10 minutes (`IdentityOtpOptions.ttl`) |

Codes suit apps where people read mail on their phone and sign in on a
laptop. Links are one click when it is the same device. Offering both is
common.

## Wire it up

Links need the token flow and a `send_sign_in_link` hook. Codes need an
`OtpStore` passed as `otp=IdentityOtpOptions(store=...)` and a
`send_sign_in_code` hook.

In `accounts.py` from [Add login](add-login.md), keep `users = Users()` and replace the service setup with this block.

<!-- prelude
from typing import Any, cast
from udibo.oauth2.identity import IdentityUserStore
users = cast("IdentityUserStore[Any]", None)
-->
```python no_run
from udibo.oauth2.identity import (
    CodeDeliveryMessage,
    DeliveryHooks,
    DeliveryMessage,
    IdentityOtpOptions,
    IdentityService,
    MemoryOtpStore,
    MemoryTokenFlowStore,
    TokenFlowService,
)


async def send_link(message: DeliveryMessage) -> None: ...  # Mail `message.url` to `message.to`.


async def send_code(
    message: CodeDeliveryMessage,
) -> None: ...  # Mail `message.code.expose()` to `message.to`.


identity = IdentityService(
    users=users,
    tokens=TokenFlowService(store=MemoryTokenFlowStore()),
    otp=IdentityOtpOptions(store=MemoryOtpStore()),
    delivery=DeliveryHooks(send_sign_in_link=send_link, send_sign_in_code=send_code),
    base_url="https://auth.example.com",
)
```

## Implement `OtpStore`

`MemoryOtpStore` is for development and tests. In production, codes live in
your database or Redis. The store keeps only a SHA-256 of each code, bound to
the email and purpose, plus its remaining attempts. The method that must be
atomic counts an attempt before the code is compared, so no more than the
budget of guesses ever reach the comparison, even from parallel requests.
Prove it with `OtpStoreContract` from `udibo.oauth2.testing.contract`.

## The request half: identical for everyone

`request_sign_in_link` and `request_sign_in_code` answer the same whether or
not the address has an account, and report a failed send only through
events. Answer the user the same way in every case ("If that address has an
account, we sent it a link"), so the form cannot be used to find out who
has an account.

Each new request voids the previous link or code for that account.

## The verify half

A sign-in link opens your page at `/signin-link?token=...`; a code is typed
into your form. Either way the result names the user, and starting the
session is your job:

Append these functions to the passwordless version of `accounts.py`.

<!-- prelude
from typing import Any, cast
from udibo.oauth2.identity import IdentityService
identity = cast("IdentityService[Any]", None)
-->
```python no_run
from udibo.oauth2.identity import SignInLinkConsumed, create_sign_in_link_binding


async def ask_for_link(email: str) -> str:
    """The request form's handler: returns the nonce for this browser's cookie."""
    binding = create_sign_in_link_binding()
    await identity.request_sign_in_link(email, binding=binding.binding)
    # Keep the nonce in this browser: an HttpOnly, __Host- cookie.
    return binding.nonce.expose()


async def open_link(token: str, nonce_cookie: str | None) -> str | None:
    """The link's page: the user to start a session for, or None."""
    consumed = await identity.consume_sign_in_link(token, nonce=nonce_cookie, require_binding=True)
    return consumed.user_id if isinstance(consumed, SignInLinkConsumed) else None


async def enter_code(email: str, code: str) -> str | None:
    """The code form's handler, after `await identity.request_sign_in_code(email)`."""
    verified = await identity.verify_sign_in_code(email=email, code=code)
    return verified.user_id if verified else None
```

Every refusal of a code is `None`: wrong, expired, spent and unknown look the
same. A link answers `SignInLinkRefusal.EXPIRED`, `INVALID` or
`OTHER_BROWSER`; show the user a "request a new link" page for each.

A successful link or code is a first factor like a password. When the user
has MFA, send them through the same challenge before the session starts (see
[Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)).

## Bind links to the browser that asked

An unbound link signs in whoever opens it. Mail can be forwarded, previewed
by a scanner or read on a shared machine, so bind each link to the browser
that asked for it, as above. `create_sign_in_link_binding` returns a random
nonce for that browser to keep and its hash for the link to carry; the link
redeems only where the nonce hashes to the binding. A link opened in another
browser answers `OTHER_BROWSER` and stays unspent, so the user can still open
it on the right device.

Pass the browser's existing nonce cookie to `create_sign_in_link_binding`
when it has one, so a link it asked for earlier for another account keeps
working. Pass
`require_binding=True` on the consume side to refuse links minted without
one.

## Throttling keys

Requests and verifications are throttled per address: by default with an
in-memory limit of 10 per 15 minutes in each process. In production set
`rate_limiters=IdentityRateLimiters(sign_in_link=..., sign_in_code=...)` (or
one `rate_limiter` for every flow) over a store every instance shares. The code budget stops guessing a single
code; the rate limit stops requesting fresh codes to guess again. Add a
per-IP limit at your route as well, since one attacker can try many
addresses.

## A password reset voids both

`reset_password` voids every outstanding sign-in link and code for the user,
so a link mailed before the reset cannot be used after it.

## Codes for other purposes

`EmailOtpService` is the code machinery on its own, for a purpose other than
sign-in: confirming a new email address, or step-up before a sensitive
action. It keys codes by email and a purpose string, so a code minted for one
purpose never verifies another.

## Before going live

- Use stores shared by every instance for the token flow, the codes and the
  rate limits.
- Bind sign-in links to the requesting browser, and require the binding.
- Answer every request the same, whether or not the account exists.
- Put passwordless sign-ins through your MFA gate.
- Keep the `__Host-` nonce cookie `Secure`, `HttpOnly` and `SameSite=Lax`.
