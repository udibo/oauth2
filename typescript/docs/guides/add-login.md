# Add login to an existing app

For an Express app signing users in through an OpenID provider, see
[Add sign-in to Express](add-sign-in.md).

Wire sign-up, sign-in, password reset, email verification, and brute-force
protection into an app that already has a users table. By the end you have an
`IdentityService` running over your own database and sessions, with delivery
hooks feeding your mailer, explicitly configured rate limits and lockout, and
authentication events for your audit log. The library owns the flows and the
crypto; your app keeps owning its schema, its ORM, its session cookie, and its
UI.

If you are starting from scratch instead, the [quickstart](../quickstart.md)
gets you to a first login on in-memory stores; this guide is the production
version of the same wiring.

## How the pieces fit

`IdentityService` orchestrates a handful of primitives, each of which touches
your app through a small interface you implement:

| Seam                              | You implement           | Backs                         |
| --------------------------------- | ----------------------- | ----------------------------- |
| `IdentityUserStore`               | over your users table   | all flows                     |
| `TokenFlowStore`                  | one small table         | reset / verify / unlock links |
| `RevocableSessionService`         | over your session store | revocation on password reset  |
| `ListableSessionService`          | same store (optional)   | "where you're signed in" list |
| `DeliveryHooks`                   | your mailer             | emailed action links          |
| `RateLimitStore` / `LockoutStore` | Redis or DB             | shared-state protection       |
| `IdentityEventHook`               | your audit log          | observability                 |

There is no adapter package per database and no migration the library imposes.
Each seam is a few dozen lines over whatever data layer you already run — the
snippets below use Drizzle-style queries over Postgres; any ORM or raw SQL can
implement the contracts.

Everything below imports from `@udibo/oauth2/identity`.

## Implement `IdentityUserStore` over your database

This is the one required seam. The service addresses users only by opaque `id`,
so your schema stays untouched — you add two credential columns (or a
credentials table) and implement its required members:

```ts
import type { IdentityUser, PasswordCredential } from "@udibo/oauth2/identity";

interface IdentityUserStore<User extends IdentityUser> {
  create(
    profile: Record<string, unknown>,
    credential: PasswordCredential,
  ): Promise<User>;
  findByIdentifier(identifier: string): Promise<User | undefined>;
  findByEmail(email: string): Promise<User | undefined>;
  emailOf(user: User): string | undefined | Promise<string | undefined>;
  getCredential(userId: string): Promise<PasswordCredential | undefined>;
  setCredential(userId: string, credential: PasswordCredential): Promise<void>;
  resetCredential(userId: string, credential: PasswordCredential): Promise<number>;
  replaceCredential(
    userId: string,
    expected: PasswordCredential | undefined,
    credential: PasswordCredential,
    binding?: { legacyCredential?: string },
  ): Promise<boolean>;
  markEmailVerified(userId: string, email?: string): Promise<void>;
  getLegacyCredential(userId: string): Promise<string | null>;
  clearLegacyCredential(userId: string): Promise<void>;
}
```

`getLegacyCredential` and `clearLegacyCredential` hold hashes imported from
another provider. A store that never imports them returns `null` and does
nothing — see [migrate-passwords.md](migrate-passwords.md).

Each method's contract, including what it must do for enumeration safety:

- **`create(profile, credential)`** — insert the user and the hashed credential
  in one step (one transaction; no window where the user exists without a
  password). `profile` is whatever your sign-up form posted, so validate it here
  — it is your app's fields, not the library's. Enforce email uniqueness with a
  database constraint, not a pre-check, and translate the violation to
  `IdentityError("identifier_taken")` so the mounted routes return a `409`.
- **`findByIdentifier(identifier)`** — the sign-in lookup. Normalize the same
  way you normalize at write time (trim, lowercase email) or users will fail to
  sign in with the address they registered. If sign-in accepts email _or_
  username, branch here — `classifyIdentifier` from the same subpath tells them
  apart.
- **`findByEmail(email)`** — the reset/verification-request lookup. Return
  `undefined` for an unknown email and do nothing else; the service already
  guarantees `requestPasswordReset` resolves identically either way, so your
  store must not log, throw, or otherwise behave observably differently. The
  service calls it again when an emailed reset, sign-in or unlock link is
  redeemed: the link works only while the address it was sent to still
  resolves to the same user, so a link mailed to an address the account has
  since given up is refused. Normalize here as you do at write time — a
  lookup that case-folds lets a link requested with a differently cased
  address still redeem.
- **`emailOf(user)`** — the address stored for the user `findByEmail`
  returned. Reset links, sign-in links and sign-in codes go to that address
  rather than to the string the requester typed, so a lookup
  that folds case or Unicode never mails a spelling the account does not hold.
  The request throttles still key on the typed address, lower-cased, so pass
  the service an address normalized the way `findByEmail` folds it.
- **`getCredential(userId)`** — return the stored `{ hash, salt }`, or
  `undefined` for accounts with no password (e.g. SSO-only). The service burns a
  comparable hashing delay on `undefined` so a password-less account is not
  distinguishable by response timing — you just return what's there.
- **`setCredential(userId, credential)`** — overwrite the credential, for your
  own admin tooling and seeding.
- **`resetCredential(userId, credential)`** — complete a password reset in one
  transaction: write the credential, drop any imported hash, and revoke every
  session of the user your database holds. Return how many sessions it
  revoked. On a throw, none of those writes may survive.
- **`replaceCredential(userId, expected, credential)`** — atomic
  compare-and-set for automatic rehash and imported-password upgrades. Compare
  the stored hash, salt and params with `expected`; `undefined` means no native
  credential may exist. Return `false` without writing if anything changed. A
  store that keeps imported hashes also compares `binding.legacyCredential`
  ([migrating users](migrate-passwords.md#wiring-it-up)).
- **`markEmailVerified(userId, email?)`** — flip your verified flag, for the
  address the verification link was minted for. Predicate the update on both
  the id **and** the address (see
  below) — a one-argument implementation still compiles and is still vulnerable.

Over Drizzle/Postgres:

Install `drizzle-orm` and your PostgreSQL driver. Save this adapter as
`user-store.ts` next to your app's `db.ts` (connected database) and
`schema.ts` (the users table and its `AppUser` row type).

```ts ignore
import { and, eq, isNull } from "drizzle-orm";
import { IdentityError, type IdentityUserStore } from "@udibo/oauth2/identity";

import { db } from "./db.ts";
import { type AppUser, users } from "./schema.ts";

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

async function findUserByEmail(email: string): Promise<AppUser | undefined> {
  const [user] = await db.select().from(users)
    .where(eq(users.email, normalizeEmail(email)));
  return user;
}

export const userStore: IdentityUserStore<AppUser> = {
  async create(profile, credential) {
    const email = normalizeEmail(String(profile.email ?? ""));
    try {
      const [user] = await db.insert(users).values({
        email,
        name: String(profile.name ?? ""),
        passwordHash: credential.hash,
        passwordSalt: credential.salt,
        passwordParams: credential.params ?? null,
      }).returning();
      return user;
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw new IdentityError("identifier_taken", undefined, {
          cause: error,
        });
      }
      throw error;
    }
  },
  findByIdentifier: (identifier) => findUserByEmail(identifier),
  findByEmail: (email) => findUserByEmail(email),
  async getCredential(userId) {
    const [user] = await db.select().from(users).where(eq(users.id, userId));
    if (!user?.passwordHash) return undefined;
    return {
      hash: user.passwordHash,
      salt: user.passwordSalt,
      params: user.passwordParams ?? undefined,
    };
  },
  async setCredential(userId, credential) {
    await db.update(users).set({
      passwordHash: credential.hash,
      passwordSalt: credential.salt,
      passwordParams: credential.params ?? null,
    }).where(eq(users.id, userId));
  },
  async replaceCredential(userId, expected, credential) {
    const unchanged = expected
      ? and(
        eq(users.passwordHash, expected.hash),
        eq(users.passwordSalt, expected.salt),
        expected.params
          ? eq(users.passwordParams, expected.params)
          : isNull(users.passwordParams),
      )
      : and(
        isNull(users.passwordHash),
        isNull(users.passwordSalt),
        isNull(users.passwordParams),
      );
    const updated = await db.update(users).set({
      passwordHash: credential.hash,
      passwordSalt: credential.salt,
      passwordParams: credential.params ?? null,
    }).where(and(eq(users.id, userId), unchanged)).returning({ id: users.id });
    return updated.length === 1;
  },
  async markEmailVerified(userId, email) {
    await db.update(users).set({ emailVerified: true })
      .where(and(eq(users.id, userId), eq(users.email, email!)));
  },
};
```

Two details in that store are load-bearing.

**`markEmailVerified` takes the address the link was minted for.** The service
passes the email carried on the verification token, and the update above only
marks the account verified when that address is _still_ the account's email. A
one-argument implementation compiles, and it is vulnerable: a user can request a
link for `a@example.com`, change their address to `b@example.com`, then click
the old link and have `b@example.com` marked verified without ever proving
control of it. A verified address gates account recovery and account linking, so
that is a takeover primitive. Predicate on the address.

**Persist `credential.params`.** A credential is self-describing: it records the
algorithm and work factor it was minted with, which is what lets the work factor
be raised later without a forced reset. A credential stored with no `params` is
read as the original PBKDF2-SHA-256 at 100,000 iterations and transparently
rehashed on that user's next successful sign-in when `replaceCredential` is
implemented. If a store **drops** `params` from a new or upgraded credential,
verification uses the wrong work factor and the next sign-in fails. Persist the
complete credential together; one `jsonb`/`text` column for `params` is enough.

## Password hashing

You don't wire hashing so much as stop doing it yourself. `IdentityService`
constructs a `PasswordIdentityService` by default — PBKDF2-SHA-256 at
`DEFAULT_PBKDF2_ITERATIONS` (600,000), fresh random salt per hash, constant-time
verify — and calls it before your store ever sees a credential. Your obligations
are the three columns above (`hash` and `salt`, both hex strings, plus `params`)
and never accepting a plaintext password through any other code path.

**The work factor is configurable and upgrades one login at a time.** Pass
`new PasswordIdentityService({ iterations })` as the service's `passwords`
option to raise or lower it. Raising it later is free: each credential records
its own work factor in `params`, so a credential minted under an older setting
still verifies, and `IdentityService` uses `replaceCredential` to rehash it
after it verifies on the owner's next successful sign-in. A credential with no
`params` at all is treated as `LEGACY_PBKDF2_ITERATIONS` (100,000) and upgraded
the same way. A persist failure during that rehash is logged and swallowed — a
storage hiccup must never deny a sign-in the credential just proved. An atomic
replacement that returns `false` means a newer credential superseded the one
just checked, so the service re-reads it and re-verifies the password: a sign-in
that lost the race to another correct sign-in still succeeds, while one that
lost to a reset or a change to a different password is rejected.

Measure hashing and verification on your deployment hardware and choose a work
factor consistent with your security and latency requirements.

**Choosing a native format.** Prefer Argon2id for new deployments on Node
24.7 or later. The built-in Node crypto implementation runs asynchronously.
Use PBKDF2-SHA-256 with an appropriately validated provider where FIPS rules
apply. Algorithm choice alone does not establish compliance.

**Check stored costs before enabling mixed reads.** The standalone PBKDF2
reader defaults to a 10,000,000 iteration limit. Higher stored costs fail
verification at that limit. An explicitly higher standalone writer cost raises its read limit too.
The mixed reader has a fixed PBKDF2 budget. Set its iteration count to at
least the largest native count already stored, including 100,000 for rows
without parameters. It defaults to 600,000 and cannot exceed 10,000,000.
Rows above that budget fail closed. Keep the same budget through rollback.

Every mixed native check, including a missing account, spends the configured
PBKDF2 count plus one padding iteration in two calls and runs Argon2id at
19, 32 and 64 MiB in sequence, each with two passes and one lane. Only the
matching profile can authenticate. Creating a credential spends the same
budget because the service also uses that operation for missing accounts.
Limit concurrent sign-ins before lookup and measure the full schedule under
load. Allow extra time for foreign verifiers when choosing a refusal floor.

These examples assume 600,000 iterations. For a different budget, pass
`iterations` in every call to `mixed`, including in the rollback build.
First pass `PasswordIdentityService.mixed()` to every server. This keeps
PBKDF2 writes and reads both formats. Once every server and the rollback
release can read both, pass `PasswordIdentityService.mixed({ write: "argon2id" })`.
New credentials use 32 MiB, two passes and one lane. Existing PBKDF2
credentials move on successful sign-in. Returning to `mixed()` stops new
Argon2id writes and preserves those already made. Only use
`mixed({ migrateFromArgon2id: true })` to move them back deliberately.

Preserve `params.settings` exactly. Native Argon2id stores
`v=19,m=32768,p=1` there and records the pass count in `iterations`.
The reader also accepts 19456 and 65536 KiB at the same version, pass count
and parallelism. The salt represents 16 raw bytes in hex. PBKDF2 uses the
salt text as written. Reuse the mixed hasher to limit active work to two sign-ins. Rate limit requests before lookup and set the failed-sign-in floor
above your slowest refusal including queue time.

Construct it explicitly only when something else needs the same hasher — for
example a legacy sign-in path you're migrating:

```ts
import { PasswordIdentityService } from "@udibo/oauth2/identity";

declare const plaintext: string;

const passwords = new PasswordIdentityService();
const credential = await passwords.hash(plaintext);
const ok = await passwords.verify(plaintext, credential);
```

Pass it via the service's `passwords` option so both paths share one
implementation.

## Store reset and verification tokens

Password reset, email verification, and account unlock share one token mechanic:
mint a high-entropy single-use token, store **only its SHA-256 hash**, email the
raw token, consume it once. `TokenFlowService` owns that lifecycle; you give it
a `TokenFlowStore`:

```ts
import type { TokenFlowRecord } from "@udibo/oauth2/identity";

interface TokenFlowStore {
  save(record: TokenFlowRecord): Promise<void>;
  get(tokenHash: string): Promise<TokenFlowRecord | null>;
  markConsumed(tokenHash: string, consumedAt: number): Promise<boolean>;
  deleteBySubject(purpose: string, subject: string): Promise<void>;
  replacePending(record: TokenFlowRecord): Promise<void>;
}
```

One table backs it — `tokenHash` (primary key), `purpose`, `subject`, `data`
(jsonb), `expiresAtMs`, `consumedAtMs`, `createdAtMs` — mapping one-to-one onto
`TokenFlowRecord`. Because only hashes are stored, a leaked table or log line
can't be replayed as a working link. `get` returns a record whatever its state,
expired and consumed included. `markConsumed` must be a conditional write
(`UPDATE … WHERE token_hash = $1 AND consumed_at IS NULL`, checking the row
count) that returns `true` only for the caller that claimed the record — that is
what keeps a link single-use under concurrent redemption. `deleteBySubject`
voids a user's outstanding links for one purpose, for example after a password
reset. `replacePending` deletes the pair's pending records and saves the new
one in one atomic step, serialized on `(purpose, subject)`, so when a new reset
link is issued only the latest emailed link works, even under two concurrent
requests.

```ts
import { TokenFlowService } from "@udibo/oauth2/identity";
import type { TokenFlowStore } from "@udibo/oauth2/identity";

declare const tokenStore: TokenFlowStore;

const tokens = new TokenFlowService({ store: tokenStore });
```

A `MemoryTokenFlowStore` ships for development and tests.

## Verify an email address

`requestEmailVerification({ userId, email })` mails a single-use link, and
`verifyEmail({ token, sessionUserId })` spends it. Pass the id of the user
signed in on the request that presents the link, read from your session, or
`null` when there is none. The link verifies only for the account it was minted
for:

| Request presenting a live link     | Result             | Link     |
| ---------------------------------- | ------------------ | -------- |
| Signed in as the link's account    | `success`          | Spent    |
| No session                         | `sign-in-required` | Unspent  |
| Signed in as a different account   | `wrong-account`    | Unspent  |

An `expired` or `invalid` link reports that whoever presents it. On either
refusal, send the person to sign in as the right account and bring them back to
the same link.

```ts
import type { IdentityService } from "@udibo/oauth2/identity";

declare const identity: IdentityService<{ id: string }>;
declare function currentUserId(): string | undefined;
declare function signInThenReturnTo(link: string): void;
declare const token: string;

const result = await identity.verifyEmail({
  token,
  sessionUserId: currentUserId() ?? null,
});
if (result.status === "sign-in-required" || result.status === "wrong-account") {
  signInThenReturnTo(`/verify-email?token=${encodeURIComponent(token)}`);
}
```

`honoIdentityRoutes` answers the refusals with `401`
`{ error: "sign_in_required" }` and `403` `{ error: "wrong_account" }`.

## Sessions: visibility and revocation

The library never creates sessions — after `signIn` returns a user, setting your
cookie is your code. What the flows need back from your session layer is
revocation, expressed as `RevocableSessionService`:

```ts
interface RevocableSessionService {
  revokeAllByUser(userId: string): Promise<number>;
  revokeOthers(userId: string, keepSessionId: string): Promise<number>;
}
```

Implement both over your session storage and pass it as the service's `sessions`
option. `resetPassword` then calls `revokeAllByUser` — without this, a
compromised account's other devices stay signed in after the rightful owner
resets the password. `revokeOthers` powers "sign out everywhere else" on your
own settings page: it keeps the session the user is sitting in and ends the
rest, which is what someone who has just changed their password expects.

Your login session is rarely the only thing that keeps someone signed in. When
the app signs itself in through `@udibo/oauth2/hono/bff` against its own
authorization server, each browser also holds a BFF session carrying an access
and a refresh token. End those in the same call, or a cookie or refresh token
copied before the reset keeps working until the session's maximum age: destroy
the user's BFF sessions with the session store's `destroyByLogout({ sub })`,
and revoke every token issued to the user with the token store's
`revokeByUser(userId)`, which also ends their refresh-token families
(`MemoryTokenStore` implements it; a database store needs an index on the
user id, and `runTokenStoreContractTests` and
`runTokenRotationContractTests` check it). `EncryptedCookieSessionStore` keeps
no server-side record and cannot end a user's sessions; revoking the tokens is
then what stops `bff.protect()` accepting them.

End what has not become a token yet too. An authorization code waiting to be
exchanged (10 minutes in `MemoryAuthorizationCodeService`) and a device
approval waiting for the device's next poll (up to 30 minutes in
`MemoryDeviceAuthorizationService`) each still mint tokens after the reset, so
a callback URL kept from before it signs the browser back in. Revoke the user's
pending codes and device approvals (again an index on the user id), and do it
before revoking the tokens: the grants claim a code or approval and store its
tokens in one step through the token store's `exchangeCode` and
`exchangeDeviceCode`, so an exchange running during the reset either loses its
claim or has stored tokens that the token revocation then finds.
`MemoryTokenStore` claims from the code and device stores it is constructed
with, so pass it both. An
authorize request or device approval that read the login session just before
the reset can still save a code or approval after the revocation, so also
record which login session granted each one and refuse it at exchange once
that session is gone: the reset ends the login sessions first, so the late
code or approval is refused, while one granted by the session `revokeOthers`
keeps still works. The
[React Router template](../../templates/react-router/README.md) wires all of
this into its `sessions` service, and the
[own-auth example](../../examples/hono/app-with-own-auth/README.md) does the
same with the device grant.

The reset token is consumed before the password is written, so two concurrent
submissions of one link resolve to exactly one success and only that password is
set. `revokeAllByUser` runs after the write; if it throws, `resetPassword` emits
`password_reset.failed` (`session_revocation_failed`, with the `userId`) and
rethrows. The link is spent and the new password is in effect by then, so handle
that event: call `revokeAllByUser(userId)` again once the session store is back.
`IdentityUserStore.resetCredential` writes the password and revokes the
sessions your database holds in one transaction, so a database failure cannot
split them. A configured `sessions` service still runs after the commit, for
session state outside the database.
[Recover from partial failures](https://github.com/udibo/oauth2/blob/main/docs/recover-from-partial-failures.md) lists every
state a failing store can leave behind and how to finish each one.

`resetPassword` also voids the subject's outstanding **passwordless**
credentials — a pending sign-in link and a pending sign-in code — so a magic
link an attacker triggered before the reset stops working. Both calls are
best-effort: a failing `TokenFlowStore.deleteBySubject` leaves outstanding
links redeemable until they expire. See
[known limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md).

### Listing sessions

Revocation without visibility is half a feature: a "where you're signed in"
screen is how a user notices the device they don't recognize, and it is the only
thing that makes the revoke buttons meaningful. The listing half of the same
seam is `ListableSessionService`, an **optional** capability a stateful store
opts into:

```ts
interface SessionSummary {
  id: string;
  createdAt: Date;
  lastSeenAt: Date;
  userAgent?: string; // raw header; the UI parses it into a device label
  location?: string; // coarse place resolved from IP — never the raw address
}

interface ListableSessionService {
  listByUser(userId: string): Promise<SessionSummary[]>;
}
```

Implement it on the same object as `RevocableSessionService` and your "where
you're signed in" screen has one typed shape to render and to wire its revoke
buttons against — instead of every app inventing a different list shape and
making the same mistakes in it. The screen itself is yours to build: the package
ships the seam and the row type, not a prebuilt list component, because the
layout, the device labelling, and the confirmation flow are all product
decisions. A stateless store that can't enumerate its sessions simply omits the
method; `supportsSessionListing(sessions)` narrows to the capability, so you
offer the screen only when the store can back it.

`SessionSummary` is deliberately spare: id, created-at and last-seen timestamps,
and coarse client context. `userAgent` is the raw header your UI summarizes into
a device label; `location` is a human-readable place resolved from the IP at
creation — not the raw address. Both are optional; a store with nothing coarse
to report leaves them unset rather than reaching for a precise value that would
turn a security screen into a tracking log. The current-session marker is yours:
compare each `SessionSummary.id` against the id of the session backing the
request so the UI can label that row and make "revoke" on it mean "sign out".

Two rules keep the list honest:

- **Revocation must be immediate, not advisory.** Deleting the row has to end
  the session on the next request. If your sessions are self-contained tokens
  the server doesn't look up, a revoke button is a lie — keep a server-side
  record, or check a revocation list on every request.
- **Reads are cheap and constant; writes are not.** Bump `lastSeenAt` on a
  throttle (once a minute, say) rather than on every request, or the sessions
  table becomes your hottest write path.

### Step-up before the destructive ones

Revoking sessions, changing a password, and disabling MFA are the actions an
account takeover wants. Demand fresh proof of presence in front of them:

```ts
import { isRecentlyAuthenticated } from "@udibo/oauth2/identity";
import type { Context } from "hono";

declare function redirectToReauthentication(c: Context): Response;

export function requireRecentAuth(
  c: Context,
  session: { authenticatedAt: number },
) {
  if (!isRecentlyAuthenticated(session.authenticatedAt, 5 * 60_000, Date.now())) {
    return redirectToReauthentication(c);
  }
}
```

`authenticatedAt` is the moment the session last actively authenticated — set it
at sign-in and again after a successful re-authentication, and don't refresh it
on ordinary requests, or the window never closes.

### Back-channel logout, when the IdP owns the session

If your app consumes an external IdP through `@udibo/oauth2/hono/bff` rather
than owning its login, the provider can end sessions from its side via OIDC
Back-Channel Logout. Set `backchannelLogout: {}` and the BFF verifies each
`logout_token` with its client, against the issuer keys it already uses for ID
tokens: signature, issuer, audience, timestamps, the event claim, a `jti` and no
`nonce`. To refuse a replayed `jti`, set `backchannelLogout.replayStore` to a
`DpopReplayStore` (`MemoryDpopReplayStore` for one process, a shared store
behind a load balancer): the BFF spends each token's `jti` until its `exp` and
answers a repeat with `400 invalid_request`. The BFF verifies the token before it calls
`destroyByLogout({ sub, sid })` on your `SessionStore` — a capability
stateful stores opt into by implementing it. `MemorySessionStore` does;
`EncryptedCookieSessionStore` cannot, because a stateless store has no sessions
to enumerate, and the route stays unavailable.

The caveat worth knowing: matching prefers the id_token's `sid` claim and falls
back to `sub` only when the logout token or the session carries no `sid`. The
`sub` compared is the ID token's own, recorded on the session apart from the
user `resolveUser` returns, so an app that maps provider users to its own ids
still matches. Your session record must **carry `sid` and `sub` forward across
token refreshes** — the BFF's own refresh path preserves them, and a custom
store that drops either field on update will silently stop matching. The
failure mode is quiet and open: no error, and the sessions that survive a
logout the provider believes succeeded are exactly the long-lived ones. A DB-backed store should index both `sid` and `sub`.

## Delivery hooks: emailing the links

Transport is yours; the service mints the token, builds the URL, and hands you a
`DeliveryMessage`:

```ts
import type { DeliveryHooks } from "@udibo/oauth2/identity";

declare const mailQueue: {
  enqueue(job: {
    to: string;
    template: string;
    url?: string;
    expiresAt: number;
  }): void | Promise<void>;
};

const delivery: DeliveryHooks = {
  sendPasswordReset(message) {
    return mailQueue.enqueue({
      to: message.to,
      template: "password-reset",
      url: message.url,
      expiresAt: message.expiresAtMs,
    });
  },
  sendEmailVerification(message) {
    return mailQueue.enqueue({
      to: message.to,
      template: "verify-email",
      url: message.url,
      expiresAt: message.expiresAtMs,
    });
  },
  sendAccountUnlock(message) {
    return mailQueue.enqueue({
      to: message.to,
      template: "unlock-account",
      url: message.url,
      expiresAt: message.expiresAtMs,
    });
  },
};
```

Two rules:

- **Enqueue; don't await your mail provider in-request.** The
  `requestPasswordReset` response body is enumeration-safe, but if the known-
  account path awaits an SMTP round-trip and the unknown-account path doesn't,
  response _timing_ reveals which emails have accounts. Hand the message to a
  queue and return as soon as it accepts the job. Bound that wait too.
  If enqueueing returns a promise, return it from the hook so the service
  reports a rejected handoff through `delivery.failed`. Let a worker handle provider retries and
  [monitor both stages](../../../docs/hardening-checklist.md#if-your-app-hosts-login).
  Errors are enumeration-safe already: a token store that
  throws while minting is trapped like a throwing hook — the call still resolves
  `void`, nothing is sent, and a `credential_mint.failed` event is the only
  signal — so watch that event, because no error will reach your route.
- **`message.url` is built from the `baseUrl` you configure** — an origin (or
  origin + prefix) you control, e.g. `https://app.example.com`. Never derive
  emailed links from the incoming request's `Host` header; a host-header
  injection would poison reset emails with attacker-controlled links. The
  default paths are `/reset-password`, `/verify-email`, and `/unlock-account`
  (see `buildResetUrl` and friends to change them), so those routes in your app
  are where the links land. Omit `baseUrl` to receive only the raw
  `message.token` and compose URLs yourself.

During development, hooks that `console.log` the URL make every flow testable
with no mailer — that is exactly what the
[quickstart](../quickstart.md#follow-a-sign-in) and the
[example apps](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/app-with-own-auth)
do.

## Password policy and breached passwords

`signUp` and `resetPassword` check the policy before hashing (and before
consuming a reset token, so a weak password never burns the user's link). A
violation throws `IdentityError("weak_password")` → `422`:

```ts
import { breachedPasswordValidator } from "@udibo/oauth2/identity";

const passwordPolicy = {
  minLength: 8,
  validators: [breachedPasswordValidator()],
};
```

The defaults follow the NIST "length over composition rules" guidance: a length
floor (`minLength` 8, `maxLength` 256 as a hash-input DoS guard), no
character-class requirements. They apply even when you pass no `passwordPolicy`
at all — the check is never skipped, so every password your app can store is
bounded. `signIn` is deliberately outside the policy: it hashes whatever the
request carries, because the equal-work path that hides an unknown identifier
has to run on the submitted password as-is. PBKDF2 pre-hashes an oversized HMAC
key once and then iterates over fixed-size blocks, so a very long submitted
password costs little more than a short one. `breachedPasswordValidator` rejects
passwords found in the Have I Been Pwned corpus using the k-anonymity range API
— only the first five characters of the password's SHA-1 ever leave your
process. It **fails open** by default (an unreachable HIBP shouldn't take down
your sign-up flow); pass `failOpen: false` to invert that, and pass the
`onEvent` hook you gave `IdentityService` so each fail-open reaches your audit
store as a `password_policy.check_unavailable` event instead of a `console.warn`
—
[production deployment](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#rate-limiting-lockout-and-password-policy).

## Rate limiting and lockout

Neither is on by default: an `IdentityService` without `rateLimiter` (or
`rateLimiters.signIn`) and `lockout` puts no limit on password guesses.
Configure both before sign-in is reachable from the internet.

Two distinct protections, both consulted by `signIn`:

- **`DefaultRateLimiter`** throttles attempts per fixed window, keyed by identifier.
  Defaults: 10 attempts per 15 minutes. Unknown and known identifiers throttle
  identically, so the `429` can't be used to enumerate accounts. The sign-in
  window is keyed on the trimmed identifier's `toLowerCase()` form, or on its
  `normalizeIdentifier` form when you set one, so casings of one address share
  it. When exceeded
  it throws `IdentityError("rate_limited", …, { retryAfterMs })`, which the Hono
  routes map to `429` with a `Retry-After` header. A successful sign-in resets
  the window.
- **`DefaultAccountLockout`** counts _consecutive failures per account_ and locks the
  account once a threshold is crossed. Defaults: 10 failures → 15-minute lock.
  Each attempt is counted before its password is checked, so concurrent guesses
  get no more than the threshold between them; a success clears the count. A
  locked account's sign-in returns the same uniform, timing-equalized `null` an
  unknown identifier gets — lockout must not become an oracle for "this account
  exists and the password was close".

Both require a `store`; neither has a default, because a limit or a lock only
holds if every instance that serves sign-in reads the same counters
([the multi-instance rule](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#the-multi-instance-rule)).
Implement the small `RateLimitStore` / `LockoutStore` interfaces over Redis or
your database (lockout columns on the users table also give admins
visibility). Both `increment` contracts require atomicity — a read-modify-write
lets concurrent attempts share a count, admitting guesses past the lockout
threshold or slipping a burst past the limiter. Implement
`LockoutStore.lock` as one conditional write as well: it locks the account only
while the stored count still stands, so a lock computed by an over-budget
attempt cannot land after a concurrent successful sign-in cleared the count. It
leaves a lock that is still active alone and returns the end in force, so
concurrent attempts past the threshold cannot move the lock past the
`lockedUntilMs` the `lockout` event reported; it returns `undefined` when it
wrote nothing because the count no longer stands.
Implement `LockoutStore.release` as one atomic write too: it takes
back an attempt whose password was never checked
([a verifier that cannot check](migrate-passwords.md#when-a-verifier-cannot-check-the-password)).

```ts
import {
  DefaultAccountLockout,
  type LockoutStore,
  DefaultRateLimiter,
  type RateLimitStore,
} from "@udibo/oauth2/identity";

declare const rateLimitStore: RateLimitStore;
declare const lockoutStore: LockoutStore;

const rateLimiter = new DefaultRateLimiter({ store: rateLimitStore });
const lockout = new DefaultAccountLockout({ store: lockoutStore });
```

For a single process, tests and local development, pass the in-memory stores
explicitly. They are bounded, so they cannot grow without limit, but each
instance keeps its own: behind a load balancer every instance grants its own
attempts and a lock on one does not stop sign-in on another.

```ts
import {
  DefaultAccountLockout,
  MemoryLockoutStore,
  MemoryRateLimitStore,
  DefaultRateLimiter,
} from "@udibo/oauth2/identity";

const rateLimiter = new DefaultRateLimiter({ store: new MemoryRateLimitStore() });
const lockout = new DefaultAccountLockout({ store: new MemoryLockoutStore() });
```

`MemoryRateLimitStore` holds at most 10,000 buckets. `MemoryLockoutStore` holds
at most 10,000 records (`maxEntries`) and forgets an account's failures 24
hours after the last one (`ttlMs`), never while its lock is active.

If you want a different _algorithm_ rather than different storage, the
`rateLimiter` and `lockout` options are typed against structural interfaces —
`RateLimiter` (`check` / `reset`) and `AccountLockout` (`status` /
`recordFailure` / `reset`). Pass a plain object implementing either and the
built-in classes step aside entirely; that is the seam for a sliding window, a
token bucket, or a limiter you already operate.

`rateLimiter` is the default for all six throttled flows; `rateLimiters` gives
any of them (`signIn`, `passwordReset`, `emailVerification`, `accountUnlock`,
`signInLink`, `signInCode`) its own limiter instead, which is how you throttle
"make my server send an email" harder than sign-in — see
[protections](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md#rate-limiting-lockout-and-password-policy).

Set `normalizeIdentifier` to the form your `findByIdentifier` resolves accounts
by. `signIn` and `resetSignInThrottle` apply it before the lookup and key the
window on its result exactly, so two spellings your store treats as one account
(a phone number with and without its formatting, say) spend one window instead
of one each. If your store holds identifiers that differ only by case as
separate accounts, set it and keep their case: a successful sign-in resets its
window, and without the option `Bob` and `bob` share one.

IP-based limiting deliberately stays out of the service: it has no request
context. Apply it at the route layer in front of these endpoints, keyed on
whatever your infrastructure knows (IP, IP+identifier).

### Roll out in log-only mode

`protectionMode: "log-only"` arms both protections without blocking anyone:
every threshold crossing still emits its event (with `enforced: false`), so you
can watch a week of real traffic, confirm the defaults don't catch legitimate
users, then flip to `"enforce"` (the default) with numbers in hand.

Add this property to the options object in the `new IdentityService<AppUser>` setup below.

```ts ignore
protectionMode: "log-only",
```

### Self-service unlock

The service only knows opaque user ids, so the unlock email starts from your
event hook, where you look up the address:

```ts
import type {
  IdentityEventHook,
  IdentityService,
  IdentityUser,
} from "@udibo/oauth2/identity";

declare const identity: IdentityService<IdentityUser>;
declare function getUserById(
  id: string,
): Promise<{ email?: string } | undefined>;
declare const auditLog: { record(event: unknown): Promise<void> };

const onEvent: IdentityEventHook = async (event) => {
  if (event.type === "lockout") {
    const user = await getUserById(event.userId);
    if (user?.email) {
      await identity.requestAccountUnlock({
        userId: event.userId,
        email: user.email,
      });
    }
  }
  await auditLog.record(event);
};
```

The link lands on your `/unlock-account` route, which consumes it:

```ts
import type { IdentityService, IdentityUser } from "@udibo/oauth2/identity";

declare const identity: IdentityService<IdentityUser>;
declare const token: string;
declare function identifierFor(userId: string): string;

const result = await identity.unlockAccount(token);
if (result.status === "success") {
  await identity.resetSignInThrottle(identifierFor(result.userId));
}
```

Pass the address your `findByEmail` resolves to that user: the link is
refused as `invalid` once that address no longer finds the account.
`unlockAccount` clears the lock; `resetSignInThrottle` clears the rate-limit
window for the identifier, which is otherwise still full of the failed attempts
that caused the lock. (`resetPassword` clears the lockout on its own — an
emailed reset token proves the same account ownership — but call
`resetSignInThrottle` there too.) The discriminated result (`success` /
`expired` / `invalid`) lets the page offer a fresh link for an expired one.

## CAPTCHA at the route boundary

`CaptchaProvider` is an app-owned adapter for a bot-challenge service such as
Turnstile, hCaptcha, or reCAPTCHA. The package ships no provider. Call
`verifyCaptcha` in a route **before** `IdentityService` looks up an identifier;
the Hono identity route factory does not read a challenge token for you. Use an
app-owned handler for an endpoint that requires a challenge.

```ts
import {
  type CaptchaProvider,
  IdentityError,
  type IdentityService,
  type IdentityUser,
  verifyCaptcha,
} from "@udibo/oauth2/identity";

declare const identity: IdentityService<IdentityUser>;
declare const captcha: CaptchaProvider | undefined;
declare const captchaToken: string | null;
declare const clientIp: string | undefined;
declare const identifier: string;
declare const password: string;
declare const audit: {
  record(event: { type: string; action: string }): Promise<void>;
};

const challenge = await verifyCaptcha({
  provider: captcha,
  token: captchaToken,
  context: { ip: clientIp, action: "signin" },
});
if (challenge.degraded) {
  await audit.record({ type: "captcha.unavailable", action: "signin" });
}
if (challenge.decision === "fail") {
  throw new IdentityError("captcha_failed");
}
const user = await identity.signIn({ identifier, password });
```

Implement `CaptchaProvider.verify` by verifying the client token server-side.
Return `{ success: false }` for a forged, expired, or replayed token; throw only
when the provider cannot be reached. `verifyCaptcha` catches that outage and, by
default, returns a `"pass"` with `degraded: true` so existing rate limits and
lockout remain the fallback. Pass `failOpen: false` to refuse during outages.
With no configured provider it returns an unchallenged `"pass"`; merely wiring
the seam does not enable a challenge. A `"fail"` is a route-level refusal with
the stable `captcha_failed` code (HTTP 403), before any account lookup. Apply
the same challenge decision to known and unknown identifiers. For reset and
email-sending routes, keep the response uniform so the challenge does not become
an account-existence oracle.

See the
[extension reference](../extension-points.md#identity--udibooauth2identity) for
the seam's failure behavior and the
[`CaptchaProvider` source example](https://github.com/udibo/oauth2/blob/main/typescript/src/identity/captcha.ts)
for an adapter shape.

## The audit seam: `onEvent`

Every flow outcome emits one `IdentityEvent`: `sign_in.succeeded`,
`sign_in.failed` (with the internal reason), `sign_in.rate_limited`,
`sign_in.locked`, `lockout`, `sign_up`, and the requested / completed / failed
lifecycle of password reset, email verification, and account unlock. Persist
them in your own audit store via the `onEvent` option. Two of them are the
_only_ signal of their outcome, because the flow that produced them resolves
uniformly on purpose: `delivery.failed` (a hook threw) and
`credential_mint.failed` (the token or OTP store threw before anything was
minted). Alert on both.

The hook is awaited but isolated: a rejection is logged and swallowed, so a down
audit sink can never break sign-in. Two consequences: don't rely on it for
control flow, and report hook failures through your own channel if you need
delivery guarantees.

Events are for **server-side capture only**. They record internal outcomes —
including whether an identifier resolved to an account — so surfacing their
contents to the end user turns your audit trail into the enumeration oracle
every response in this layer is designed not to be.

## Putting it together

```ts
import {
  DefaultAccountLockout,
  breachedPasswordValidator,
  IdentityService,
  DefaultRateLimiter,
  TokenFlowService,
} from "@udibo/oauth2/identity";
import type {
  DeliveryHooks,
  IdentityUser,
  IdentityUserStore,
  LockoutStore,
  RateLimitStore,
  RevocableSessionService,
  TokenFlowStore,
} from "@udibo/oauth2/identity";

interface AppUser extends IdentityUser {
  email: string;
}

declare const userStore: IdentityUserStore<AppUser>;
declare const tokenStore: TokenFlowStore;
declare const sessionService: RevocableSessionService;
declare const delivery: DeliveryHooks;
declare const rateLimitStore: RateLimitStore;
declare const lockoutStore: LockoutStore;
declare const auditLog: { record(event: unknown): void };

const identity = new IdentityService<AppUser>({
  users: userStore,
  tokens: new TokenFlowService({ store: tokenStore }),
  sessions: sessionService,
  delivery,
  baseUrl: "https://app.example.com",
  passwordPolicy: {
    minLength: 8,
    validators: [breachedPasswordValidator()],
  },
  normalizeIdentifier: (identifier) => identifier.toLowerCase(),
  rateLimiter: new DefaultRateLimiter({ store: rateLimitStore }),
  lockout: new DefaultAccountLockout({ store: lockoutStore }),
  protectionMode: "enforce",
  onEvent: (event) => auditLog.record(event),
});
```

Expose the flows however your app routes. In Hono, `honoIdentityRoutes` from
`@udibo/oauth2/hono/identity` mounts the five **password-credential** POST
endpoints — `/signup`, `/signin`, `/password/reset-request`, `/password/reset`,
`/email/verify` — and maps `IdentityError` codes to statuses
(`invalid_credentials` 401, `invalid_token` 400, `rate_limited` 429,
`weak_password` 422, `identifier_taken` 409, `forbidden_origin` 403); your
`onAuthenticated` hook creates the session, and your `sessionUserId` reader
tells `/email/verify` who is signed in (the route is mounted only with it; see
[Verify an email address](#verify-an-email-address)). Those routes carry a same-origin
guard on unsafe methods by default — see
[known limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md) for the `csrf` option. In any other
framework — or when you want your own request shapes — call the service methods
directly from your handlers, as the flows are plain async methods. The
[React Router template](../../templates/react-router/README.md) mounts the
routes; the
[Hono example](https://github.com/udibo/oauth2/tree/main/typescript/examples/hono/app-with-own-auth)
shows direct calls from server-rendered form routes.

The factory scope stops at the password path **by design**. Passwordless, MFA,
and social carry policy the factory can't guess — where pending state lives, the
enumeration-safe response shape, transient `state`/PKCE custody, account linking
— so they stay hand-routed. Each is documented as a call-the-service path:
[passwordless](passwordless.md), [MFA](add-mfa.md), and
[social sign-in](social-sign-in.md).

## Before going live

The security checklist for this guide is the "if your app hosts login" section
of the [hardening checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md#if-your-app-hosts-login),
alongside the rest of the deployment checklist. The
[application deployment guide](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md) explains each item.

One thing that page makes explicit and this guide's snippets can obscure:
`rateLimiter` and `lockout` are **opt-in**. Construct both, or the flows run
with no throttling and no lockout. `passwordPolicy` is the exception — it runs
whether or not you pass one, at its 8–256 character defaults.
