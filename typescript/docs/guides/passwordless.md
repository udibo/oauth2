# Passwordless sign-in: magic links and email codes

Let users sign in with something they can prove they own — their mailbox —
instead of a password. `IdentityService` ships both shapes: a **magic link**
(`requestSignInLink` → `consumeSignInLink`) and a **one-time email code**
(`requestSignInCode` → `verifySignInCode`). Successful verification consumes the
credential and returns a user ID; your app decides whether to require MFA and
create a session. Request responses should not reveal account existence, but
delivery and storage timing still require attention.

This guide assumes the wiring from [add-login.md](add-login.md): an
`IdentityUserStore`, a `TokenFlowService`, and delivery hooks. Passwordless adds
one store (`OtpStore`, for codes only) and two delivery hooks.

> **Hand-routed by design.** The `honoIdentityRoutes` factory mounts only the
> password-credential path (`/signup`, `/signin`, password reset, email verify).
> Passwordless is not mounted, because the enumeration-safe response shape,
> whether `rate_limited` is swallowed, and IP throttling are app policy the
> factory can't own for you — so you call the service methods from your own
> routes, as shown below.

## Which one, and when

|                    | Magic link                                            | Email code                                    |
| ------------------ | ----------------------------------------------------- | --------------------------------------------- |
| User action        | click                                                 | type 6 digits                                 |
| Cross-device       | breaks — a bound link works only in the browser that asked | works — read on the phone, type on the laptop |
| Wrong-guess budget | not applicable (high-entropy token)                   | 5 attempts, then the code is dead             |
| Link prescanners   | corporate mail scanners can consume the token first   | unaffected                                    |
| Default lifetime   | 15 minutes                                            | 10 minutes                                    |
| Needs              | `tokens`                                              | the `otp` option                              |

Codes survive the two failure modes that make magic links frustrating: a user
signing in on a device that isn't the one holding their mail, and a security
appliance that "clicks" every link in an inbound message and burns the
single-use token before the human sees it. Links win on one thing — no typing.
Shipping both and letting the user pick is a reasonable default; shipping only
codes is a defensible one.

## Wire it up

```ts
import {
  IdentityService,
  MemoryOtpStore,
  MemoryRateLimitStore,
  MemoryTokenFlowStore,
  DefaultRateLimiter,
  TokenFlowService,
} from "@udibo/oauth2/identity";

import type { IdentityUserStore } from "@udibo/oauth2/identity";

export function createIdentityService(
  users: IdentityUserStore<{ id: string }>,
  mail: { enqueue(message: Record<string, unknown>): void | Promise<void> },
): IdentityService<{ id: string }> {
  return new IdentityService({
    users,
    tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
    otp: { store: new MemoryOtpStore() },
    baseUrl: "https://app.example.com",
    rateLimiter: new DefaultRateLimiter({ store: new MemoryRateLimitStore() }),
    delivery: {
      sendSignInLink: (message) =>
        mail.enqueue({
          to: message.to,
          template: "sign-in-link",
          url: message.url,
          expiresAt: message.expiresAtMs,
        }),
      sendSignInCode: (message) =>
        mail.enqueue({
          to: message.to,
          template: "sign-in-code",
          code: message.code.expose(),
          expiresAt: message.expiresAtMs,
        }),
    },
  });
}
```

Four things to notice.

Every store in this snippet is an in-memory one, for a single process, tests
and local development only. Each keeps its records in the process that wrote
them: a link or code issued by one instance is unknown to another, and each
instance counts its own rate-limit hits, so behind a load balancer a client
gets the limit once per instance. Before you run more than one instance,
replace them with a `TokenFlowStore`, an `OtpStore` and a `RateLimitStore` over
storage every instance shares. `DefaultRateLimiter` requires its `store` and has no
default.

`sendSignInCode` receives a `CodeDeliveryMessage`, not a `DeliveryMessage`:
there is no `url`, because a code is typed rather than clicked. Putting the code
behind a link in the email defeats the point — it re-introduces the cross-device
problem you chose codes to avoid.

The magic link lands on `/signin-link?token=…` under your `baseUrl` (see
`buildSignInUrl` to change the path). As with every other emailed link, build it
from configuration and never from the request's `Host` header.

`otp` takes only storage and the code shape (`digits`, `ttlMs`, `maxAttempts`) —
**not** a rate limiter. The service's own `rateLimiter` throttles both halves of
the code flow. Omit `otp` and `requestSignInCode` throws; omit `tokens` and
`requestSignInLink` throws.

## Implement `OtpStore`

Codes need a different store from links because they carry an attempt budget:

```ts
import type { OtpRecord } from "@udibo/oauth2/identity";

interface OtpStore {
  create(record: OtpRecord): Promise<void>;
  findActive(email: string, purpose: string): Promise<OtpRecord | null>;
  recordAttempt(id: string): Promise<number>;
  consume(id: string): Promise<boolean>;
  invalidateById(id: string): Promise<void>;
  invalidate(email: string, purpose: string): Promise<void>;
}
```

Map the table to `OtpRecord` fields `id`, `email`, `purpose`, `codeHash`,
`expiresAtMs`, `attempts`, `maxAttempts` and `createdAtMs`. Persist `subject`
when present. Store only the **hash** of the code (SHA-256, bound to email
and purpose). The stored hash cannot be submitted
as a working code, but a six-digit code has a small enough search space to
recover through offline guessing after a database disclosure. Restrict access to
these records and never log codes or hashes.

Contract details a working implementation depends on:

- **`consume` atomically claims an active code and returns `true` only once.**
  Concurrent and repeated claims return `false`; a read followed by a write is
  insufficient. Use a conditional delete/update with `RETURNING`.
- **A successful `consume` also retires the pair's older codes.** In the same
  statement, deactivate every other active record for the claimed code's
  `(email, purpose)` whose `createdAtMs` is no later than its own. A sign-in with
  the newest code then leaves no older code redeemable. Leave newer records and
  other pairs alone, and retire nothing when the claim fails. In PostgreSQL:

  ```sql
  WITH claimed AS (
    DELETE FROM otp_codes WHERE id = $1
    RETURNING email, purpose, created_at
  ), retired AS (
    DELETE FROM otp_codes AS o USING claimed AS c
    WHERE o.email = c.email AND o.purpose = c.purpose
      AND o.created_at <= c.created_at AND o.id <> $1
  )
  SELECT count(*) > 0 AS claimed FROM claimed;
  ```

- **`invalidateById` deactivates only the named record.** It discards a code
  whose send failed, so a code another request delivered survives, older or
  newer.

- **`recordAttempt` must be atomic and return the new count** —
  `UPDATE … SET attempts = attempts + 1 … RETURNING attempts`. The service
  reserves the attempt _before_ comparing the code, so at most `maxAttempts`
  guesses ever reach the comparison. A read-then-write lets concurrent verifies
  each test a guess against a stale count and blow straight through the budget.
- **`findActive` returns the active record with the greatest `createdAtMs`,**
  ordered by that field rather than by insertion: `consume` retires records by
  `createdAtMs`, so ordering by insertion under clock drift leaves the other code
  redeemable.
- **`findActive` must still return expired records.** Expiry is the service's
  concern — it needs to see the row to report `expired` distinctly from
  `invalid`.
- **"Active" means neither consumed nor invalidated.** Deleting the row on
  consume/invalidate is the simplest way to satisfy that; reap expired rows on a
  schedule or opportunistically on insert.

A store may instead keep one active code per `(email, purpose)`, with `create`
replacing the pair's code, for example as an upsert on a unique index. It
satisfies the contract with `oneActiveCode: true` (see
[Testing](testing.md#persistent-storage-contracts)). The cost is availability:
when overlapping requests each send a code and the later send fails, discarding
the later code leaves no code the user can enter.

`MemoryOtpStore` implements the contract for development and tests.

## The request half: identical for everyone

Both request methods resolve the same way whether or not the email maps to an
account. Your route must not undo that:

```ts
import { isIdentityError } from "@udibo/oauth2/identity";
import type { IdentityService } from "@udibo/oauth2/identity";

export async function requestCode(
  identity: IdentityService<{ id: string }>,
  email: string,
): Promise<{ status: number; body: { ok: true } }> {
  try {
    await identity.requestSignInCode(email);
  } catch (error) {
    if (!isIdentityError(error) || error.code !== "rate_limited") throw error;
  }
  return { status: 200, body: { ok: true } };
}
```

Catching `rate_limited` and returning the same success shape is deliberate: a
`429` on the request endpoint tells an attacker which addresses are worth
retrying. Keep the copy flat too — "If an account exists for that address, we've
sent a code" — for both branches.

The **return value** is uniform; the timing is not quite. Only the known-email
branch awaits token minting and delivery, so an attacker measuring response
latency has a residual oracle. (The _error_ is uniform too: a token or OTP store
that throws while minting is trapped like a throwing delivery hook — the call
still resolves `void`, nothing is sent, and `credential_mint.failed` is the only
signal.) Two mitigations, both at your route:

- **Return from the hook as soon as the queue accepts the job.** The default
  250 ms floor includes time spent in the hook. A slow queue can exceed it.
  Bound the enqueue time, send and retry in a worker, and
  [test with the worker paused](../../../docs/hardening-checklist.md#if-your-app-hosts-login).
- **Throttle by IP as well as by email.** The service has no request context —
  that seam is deliberately yours — and per-email limits alone don't stop a
  sweep across many addresses.

## The verify half

Codes report only success or invalid:

```ts
import type { IdentityService } from "@udibo/oauth2/identity";

export async function verifyCode(
  identity: IdentityService<{ id: string }>,
  email: string,
  code: string,
): Promise<string | null> {
  const result = await identity.verifySignInCode({ email, code });
  return result.status === "success" ? result.userId : null;
}
```

`VerifySignInCodeResult` is deliberately narrower than the underlying
`VerifyOtpResult`. `EmailOtpService.verify` distinguishes `invalid`, `expired`,
and `locked`; `verifySignInCode` collapses all three — plus "no such email" —
into `invalid`, because "your code expired" tells the sender that the address
has an account. The precise reason is still recorded server-side on the
`signin_code.failed` event, which is where it belongs.

Links get the fuller result, because a high-entropy token is not enumerable and
"this link expired, request a new one" is a real usability win. Pass the
opening browser's nonce so the link's
[browser binding](#bind-links-to-the-browser-that-asked) is checked; a link
asked for in another browser reports `other-browser` and stays unspent:

```ts
import type { IdentityService } from "@udibo/oauth2/identity";

export async function consumeLink(
  identity: IdentityService<{ id: string }>,
  token: string,
  browserNonce: string | undefined,
): Promise<
  | { userId: string; email?: string }
  | { retry: boolean }
  | { otherBrowser: true }
> {
  const result = await identity.consumeSignInLink(token, {
    nonce: browserNonce,
    requireBinding: true,
  });
  if (result.status === "success") {
    return { userId: result.userId, email: result.email };
  }
  if (result.status === "other-browser") return { otherBrowser: true };
  return { retry: result.status === "expired" };
}
```

An expired or spent link reports `expired` or `invalid` whichever browser
opens it, so `other-browser` is only ever said about a live link. The example
sets `requireBinding`, which refuses unbound links too; an app that starts
binding links leaves it off until the unbound links it already sent have
expired.

`success` carries the `email` the link was sent to. Use that address, not the
one the account holds when your route runs, for anything the sign-in proves
about the mailbox, such as marking the address verified: the account's address
can change between the token being spent and your code reading the user.

A link only redeems while the address it was mailed to still finds the same
account through your store's `findByEmail`. If the account's email has moved
since the link was requested, `consumeSignInLink` reports `invalid`, so a
mailbox the account no longer uses cannot sign in to it.

Whichever half returned a `userId`, three things are still your job:

1. **Re-resolve the user.** An account deleted or disabled since the code or
   link was minted must be treated as a failed sign-in, not signed in.
2. **Run your MFA gate.** Passwordless must not be the path around a second
   factor — see
   [add-mfa.md](add-mfa.md#the-challenge-one-gate-every-sign-in-path).
3. **Create the session.** The library never does.

## Bind links to the browser that asked

A sign-in link is a bearer credential: whoever opens it signs in, in whatever
browser they open it in. Binding it to the browser that asked for it means a
link that is forwarded, or opened from a mailbox on another device, cannot sign
that other browser in; it asks for a sign-in email of its own instead.

The token stores the binding it was requested with, and `consumeSignInLink`
checks the opening browser's nonce against that stored value. The binding the
link carries is not a secret and is not what decides: someone who holds the
link cannot redeem it by setting a nonce of their own. Keep the link out of
logs, `Referer` and browser history as the checklist below says all the same.

When the email is requested, `createSignInLinkBinding` returns a random `nonce`
to keep in the requesting browser and its `binding`, the nonce's SHA-256. Keep
the nonce in an `HttpOnly`, `SameSite=Lax` cookie that lives at least as long
as the link, and pass the binding to `requestSignInLink`, which stores it with
the token and adds it to the link as the `binding` query parameter:

```ts
import { createSignInLinkBinding } from "@udibo/oauth2/identity";
import type { IdentityService } from "@udibo/oauth2/identity";

export async function requestLink(
  identity: IdentityService<{ id: string }>,
  email: string,
  heldNonce: string | undefined,
): Promise<{ setCookie: string }> {
  const { nonce, binding } = createSignInLinkBinding(heldNonce);
  await identity.requestSignInLink(email, { binding });
  return {
    setCookie: `__Host-sign_in_link=${nonce.expose()}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=900`,
  };
}
```

The `__Host-` prefix keeps another subdomain of your site from planting a nonce
of its choosing in the browser; a planted nonce would let a link requested in
another browser pass the check. Pass the nonce the browser already holds: a well-formed one is kept, so an
earlier link that browser was sent still works there. Set the cookie on every
request, whether or not the address has an account, so the response does not
reveal which addresses do. When the link is opened, read the cookie and pass it
to `consumeSignInLink` as `nonce`, as in the verify half above. The comparison
runs in constant time and refuses a missing or malformed nonce. Set
`requireBinding` once every link your app sends is bound, so a link minted
without a binding is refused too. Clear the cookie once the link has signed the
browser in.

`SameSite=Lax` is enough because the landing page posts the token from the
same site. A delivery hook that builds its own URL from `token` gets the
binding as `message.binding` and must add it to the link itself.

## Throttling keys

Both flows throttle on the service's `rateLimiter`, keyed by case-folded email
so casing variants share one window:

| Flow                                     | Key                  |
| ---------------------------------------- | -------------------- |
| `requestSignInLink`                      | `pwless:<email>`     |
| `requestSignInCode` / `verifySignInCode` | `otp:signin:<email>` |

The code flow deliberately shares one key between request and verify: an
attacker who can burn attempts _and_ mint fresh codes at will gets an unbounded
number of guesses at six digits. A successful `verifySignInCode` resets the
window. On top of that, each individual code carries its own budget
(`maxAttempts`, default 5) and dies when it is spent — so the two limits cover
"guess this code" and "keep asking for new codes" separately.

Running more than one instance, back the limiter with a shared `RateLimitStore`
over Redis or your database; a per-process counter multiplies every limit by
your instance count.

## A password reset voids both

`IdentityService.resetPassword` drops the subject's pending sign-in links and
the pending sign-in code once the password changes, so a link an attacker
requested before the reset cannot be walked in on afterwards. It drops the
links through `TokenFlowStore.deleteBySubject`, and it reaches the
email-keyed code through the `data.email` that `requestPasswordReset` records on
the reset token, so an app that mints reset tokens through
`TokenFlowService.create` itself gets the link half only.

## Codes for other purposes

`EmailOtpService` is purpose-generic — `purpose` is a free string — so the same
machinery covers step-up confirmation, email change, or high-value action
approval without a second implementation:

```ts
import { EmailOtpService, MemoryOtpStore } from "@udibo/oauth2/identity";

const otp = new EmailOtpService({
  store: new MemoryOtpStore(),
  ttlMs: 5 * 60_000,
  maxAttempts: 3,
});

export async function confirmPayout(
  email: string,
  code: string,
): Promise<boolean> {
  const result = await otp.verify({ email, purpose: "payout", code });
  return result.status === "success";
}
```

Used standalone it takes its own `rateLimiter`; used through `IdentityService`
it does not, because the service throttles for it. Sequential requests for a
`(email, purpose)` pair invalidate earlier codes. Invalidation and creation are
separate operations, so concurrent requests can leave multiple live codes. A
successful verify ends that: `consume` of the newest code retires the older
ones. Until then only the newest can be entered; an older one becomes
enterable only if the newer is discarded. Serialize issuance
across instances, or keep one code per pair in the store, if your app requires
only one outstanding code. Atomic `consume` ensures each individual code can
succeed only once.

A six-digit code has only one million possible values. Hash it at rest, restrict
access to the store, and retain it briefly, but do not treat the hash as
protection against offline guessing after a database disclosure.

## Security checklist

Before going live:

- [ ] **Request responses are uniform** in status, body, copy, and — as far as
      you can manage — timing. `rate_limited` is caught and reported as the same
      success.
- [ ] **Mail is enqueued, never awaited in-request**, and the route is throttled
      by IP in addition to the service's per-email limit.
- [ ] **`recordAttempt` is a single atomic statement** returning the new count.
- [ ] **Codes are stored hashed**; nothing logs the raw code, including your
      delivery callback's error paths.
- [ ] **Links are built from configured `baseUrl`**, arrive over HTTPS, and the
      landing route consumes the token on a **POST** (or immediately redirects
      without the token in the URL) so it doesn't leak through `Referer` or
      browser history.
- [ ] **Codes are not embedded in a link** in the email body.
- [ ] **Links are bound to the requesting browser**:
      `consumeSignInLink` gets the browser's `nonce` (with `requireBinding`
      once every link is bound), and the nonce lives only in an `HttpOnly`,
      `__Host-` prefixed cookie.
- [ ] **The user is re-resolved and the MFA gate runs** before any session is
      created.
- [ ] **`signin_link.*` and `signin_code.*` events are captured** server-side
      only; their `reason` fields are enumeration-grade detail.
