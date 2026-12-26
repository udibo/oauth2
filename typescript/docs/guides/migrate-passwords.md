# Migrate existing passwords into your application

Import existing password hashes when moving your application to its own login.
This requires an export you are authorized to use and a verifier for its format.
When those are available, users can keep their passwords.
`@udibo/oauth2/identity` verifies each user's existing (foreign-format) password
hash on their first sign-in and, on a match, transparently rehashes the password
into the package's native format. Users keep signing in with the password they
already have; the migration completes one login at a time.

- **[The model: upgrade-on-login](#the-model-upgrade-on-login)**
- **[Which algorithms are built-in vs. bring-your-own](#which-algorithms-are-built-in-vs-bring-your-own)**
- **[Wiring it up](#wiring-it-up)**
- **[Bring-your-own verifiers (bcrypt / argon2 / scrypt)](#bring-your-own-verifiers)**
- **[Bulk-importing your users](#bulk-importing-your-users)**
- **[Users with no hash to import](#users-with-no-hash-to-import)**
- **[Auditing the migration](#auditing-the-migration)**
- **[Move to another authorization server](#move-to-another-authorization-server)**

Passwords are one part of a move. If the application still signs in through
another provider's SDK, or runs its own server on another OAuth library, first
[adopt the package with your current provider](adopt-with-your-current-provider.md).
That is phase A of a two-phase path, and it changes no users. This guide's
import belongs to phase B, described in
[Move to another authorization server](#move-to-another-authorization-server).

Automatic upgrades go through `IdentityUserStore.replaceCredential`. It
atomically compares the currently stored credential with the expected
credential before replacing it; `undefined` expects no native credential during
legacy import. If a password reset won the race, return `false`. Resets use
`resetCredential`.

## The model: upgrade-on-login

You import each user with their **foreign password hash** stored in a
`legacyCredential` column and **no native credential**. On sign-in,
`IdentityService`:

1. Checks the native credential first (absent for a not-yet-migrated user).
2. Reads the foreign hash via `IdentityUserStore.getLegacyCredential` and runs
   it through the configured `legacyVerifiers` (the first whose `canVerify`
   accepts the hash string).
3. On a match: rehashes the plaintext into the native PBKDF2 format
   (`replaceCredential`), clears the foreign hash (`clearLegacyCredential`),
   emits a `password.upgraded` event, and signs the user in.
4. From then on the native path is used — the foreign verifier is never called
   for that user again.

The response is uniform (`null`), the return value never reveals whether an
account exists, and the timing does not either: a wrong password for a
not-yet-migrated account runs your (possibly slow, BYO) verifier where a
migrated one runs a single native verify, so every rejected `signIn` is held to
`failedSignInFloorMs` — 250 ms by default, measured from the start of the call
rather than added to its work. Unpadded, that difference would name exactly the
accounts still carrying an imported hash to any unauthenticated caller.

**Size that floor against your slowest verifier.** A branch that outruns it
returns as soon as its own work finishes, and whatever it spends above the floor
is visible again — bcrypt at a high cost factor, or an argon2 verifier, can
easily cost more than 250 ms, so measure yours and raise the option to suit.
Per-IP throttling at your route is still worth having during the migration
window; it bounds the volume the floor makes uniform.

Native credentials are authoritative: once a user has a native credential (after
their first legacy sign-in, or any password reset/change), the imported hash is
never consulted again — a wrong password can't fall back to a stale foreign hash
— so a reset can't be silently reverted.

## Which algorithms are built-in vs. bring-your-own

The package ships **zero new runtime dependencies** — it uses Web Crypto only.
That single constraint decides what can be built-in:

| Family                     | Status       | Why                                                                                                    |
| -------------------------- | ------------ | ------------------------------------------------------------------------------------------------------ |
| **PBKDF2** (SHA-1/256/512) | **Built-in** | PBKDF2 is a Web Crypto primitive (`crypto.subtle.deriveBits`); `pbkdf2Verifier()` handles it dep-free. |
| **bcrypt**                 | BYO          | No Web Crypto primitive; needs a bcrypt implementation (Blowfish key schedule).                        |
| **argon2** (id/i/d)        | BYO          | No Web Crypto primitive; memory-hard, needs a native/WASM argon2.                                      |
| **scrypt**                 | BYO          | Not exposed by Web Crypto (Node has `node:crypto` `scrypt`); memory-hard (Salsa20/8 core).             |
| **MD5-crypt / SHA-crypt**  | BYO          | `$1$` / `$5$` / `$6$` use custom multi-round mixing, not a single digest.                              |

`pbkdf2Verifier()` reads Django (`pbkdf2_sha256$…`), PHC (`$pbkdf2-sha256$i=…`)
and passlib (`$pbkdf2-sha256$29000$…`, `$pbkdf2$…` for SHA-1) hashes.

`pbkdf2Verifier()` declines a hash it would be expensive to check, and a
declined hash reads to your app as a wrong password. It declines a stored string
longer than 2,048 characters, a checksum shorter than 16 or longer than 64
bytes, a salt longer than 1,024 bytes, and a hash whose iteration count times
the number of digest-sized blocks in its checksum is over 2,000,000, counting a
SHA-512 iteration as two. A checksum the length of its digest (20 bytes for
SHA-1, 32 for SHA-256, 64 for SHA-512) is one block, so a one-block SHA-1 or
SHA-256 hash may have up to 2,000,000 iterations (Django 6.0 stores 1,200,000)
and a SHA-512 one up to 1,000,000. If
your old system stored longer derived keys, truncate each stored checksum to the
digest length before import; the prefix of a PBKDF2 output is the shorter
derive, so the truncated hash still verifies.

**Built-in** means the package can verify it dep-free. **BYO (bring-your-own)**
means you implement the tiny `LegacyPasswordVerifier` seam using your app's own
dependency and pass it in. This is deliberate: shipping bcrypt/argon2/scrypt
would force a dependency on every consumer, and the package stays a thin,
composable layer — the same seam philosophy as `SessionStore` and the rate
limiter. Most providers store **bcrypt**, so in practice you add one small BYO
verifier.

`parsePhc` is exported to parse the PHC / modular-crypt strings
(`$argon2id$v=19$m=…$salt$hash`, `$scrypt$…`) those algorithms use, so a BYO
verifier is only a few lines.

## Wiring it up

Add a `legacyCredential` column to your users table (nullable text) and
implement the two legacy hooks below. The store must also implement atomic
`replaceCredential`, as in
[add-login.md](add-login.md#implement-identityuserstore-over-your-database);
without it passwords verify but are never migrated. For an upgrade the service
passes the imported hash it verified as `binding.legacyCredential`. When it is
present, compare it in the same `WHERE` as the native credential, as the
sample's `replaceCredential` does, so a password your rotation removed or
replaced while the verify ran is not written back. Leave the clause out when it
is absent, or rehashing a native credential stops working.
`runIdentityUserStoreContractTests` checks both with `replaceCredential` and
`legacyCredentials` on.

```ts
import {
  IdentityService,
  type IdentityUserStore,
} from "@udibo/oauth2/identity";
import type {
  IdentityUser,
  PasswordHashParams,
} from "@udibo/oauth2/identity";
import {
  type LegacyPasswordVerifier,
  pbkdf2Verifier,
} from "@udibo/oauth2/identity/migration";

interface User extends IdentityUser {
  email: string;
}

interface UserRow {
  passwordHash: string | null;
  passwordSalt: string | null;
  passwordParams: PasswordHashParams | null;
  legacyCredential: string | null;
}

declare const existingStore: IdentityUserStore<User>;
declare const bcryptVerifier: LegacyPasswordVerifier;
declare const db: {
  users: {
    find(id: string): Promise<UserRow | undefined>;
    update(id: string, patch: Partial<UserRow>): Promise<void>;
    /** One conditional UPDATE; resolves to the number of rows written. */
    updateWhere(
      id: string,
      where: Partial<UserRow>,
      patch: Partial<UserRow>,
    ): Promise<number>;
  };
};

const users: IdentityUserStore<User> = {
  ...existingStore,

  async replaceCredential(userId, expected, credential, binding) {
    const written = await db.users.updateWhere(
      userId,
      {
        passwordHash: expected?.hash ?? null,
        passwordSalt: expected?.salt ?? null,
        passwordParams: expected?.params ?? null,
        ...(binding?.legacyCredential === undefined
          ? {}
          : { legacyCredential: binding.legacyCredential }),
      },
      {
        passwordHash: credential.hash,
        passwordSalt: credential.salt,
        passwordParams: credential.params ?? null,
      },
    );
    return written === 1;
  },
  async getLegacyCredential(userId) {
    const row = await db.users.find(userId);
    return row?.legacyCredential ?? null;
  },
  async clearLegacyCredential(userId) {
    await db.users.update(userId, { legacyCredential: null });
  },
};

const identity = new IdentityService({
  users,
  legacyVerifiers: [pbkdf2Verifier(), bcryptVerifier],
});
```

`legacyVerifiers` is tried in order; put the formats you actually imported in
the list. When it's unset (or the store lacks `getLegacyCredential`), the legacy
path is skipped entirely and sign-in behaves exactly as before — imported-only
users simply have no usable password until you enable it.

## Bring-your-own verifiers

The seam is three members: a stable `id`, a synchronous `canVerify` format
sniff, and an async constant-time `verify`.

Check a hash's cost in `canVerify`, as the examples below do. A bcrypt cost,
an argon2 memory or iteration count, or scrypt's `N`, `r` and `p` are read from
the stored string, so one hash with an extreme cost would make every sign-in
attempt against it spend seconds of CPU or gigabytes of memory. Returning
`false` declines the hash, which reads to the user as a wrong password, the
same as the built-in PBKDF2 verifier's caps. The ceilings below match the Rust
port's built-in verifiers; lower them to the largest cost your old system
actually stored. The Rust and Go verifiers also run at most four checks at once;
put a similar limit around a verifier that can use this much CPU or memory.

### bcrypt (the common case)

The app adds a bcrypt dependency — e.g. `npm:bcryptjs` (pure JS, no native
build) — the package never does:

Run `npm install bcryptjs` and save this verifier as `bcrypt.ts`.

```ts ignore
import { compare } from "bcryptjs";
import type { LegacyPasswordVerifier } from "@udibo/oauth2/identity/migration";

const MAX_BCRYPT_COST = 15;

const bcryptVerifier: LegacyPasswordVerifier = {
  id: "bcrypt",
  canVerify: (phc) => {
    const cost = /^\$2[aby]?\$(\d\d)\$[./A-Za-z0-9]{53}$/.exec(phc)?.[1];
    return cost !== undefined && Number(cost) <= MAX_BCRYPT_COST;
  },
  verify: (password, phc) => compare(password, phc),
};
```

### A strict PHC reader for argon2 and scrypt

`parsePhc` is lenient: it keeps the last of a repeated parameter and puts no
limit on the salt or hash. Before trusting a cost, read the string strictly.
Accept only the parameters you expect, each exactly once, as plain decimals,
with the same size limits the built-in PBKDF2 verifier uses:

```ts
import { parsePhc } from "@udibo/oauth2/identity/migration";

function strictPhc(phc: string, id: RegExp, names: string[]) {
  if (phc.length > 2048) return null;
  const versions = phc.split("$").filter((field) => field.startsWith("v="));
  if (versions.length > 1 || !versions.every((v) => /^v=\d{1,3}$/.test(v))) {
    return null;
  }
  const parsed = parsePhc(phc);
  if (!parsed || !id.test(parsed.id) || !parsed.salt || !parsed.hash) {
    return null;
  }
  if (parsed.salt.length > 1024) return null;
  if (parsed.hash.length < 16 || parsed.hash.length > 64) return null;
  const segment = phc
    .split("$")
    .find((field) => field.includes("=") && !field.startsWith("v="));
  const pairs = segment?.split(",") ?? [];
  if (pairs.length !== names.length) return null;
  const params: Record<string, number> = {};
  for (const pair of pairs) {
    const match = /^([a-z]+)=(0|[1-9]\d{0,8})$/i.exec(pair);
    if (!match || !names.includes(match[1]) || match[1] in params) return null;
    params[match[1]] = Number(match[2]);
  }
  return { salt: parsed.salt, hash: parsed.hash, params };
}
```

### argon2

Run `npm install @node-rs/argon2`. Copy the strict PHC reader above
into `argon2.ts` and append this verifier to that file.

```ts ignore
import { verify as argon2Verify } from "@node-rs/argon2";
import type { LegacyPasswordVerifier } from "@udibo/oauth2/identity/migration";

const MAX_ARGON2_MEMORY_KIB = 262_144;
const MAX_ARGON2_ITERATIONS = 10;
const MAX_ARGON2_PARALLELISM = 16;

const argon2Verifier: LegacyPasswordVerifier = {
  id: "argon2",
  canVerify: (phc) => {
    const parsed = strictPhc(phc, /^argon2(id|i|d)$/, ["m", "t", "p"]);
    if (!parsed) return false;
    const { m, t, p } = parsed.params;
    return (
      m <= MAX_ARGON2_MEMORY_KIB &&
      t >= 1 &&
      t <= MAX_ARGON2_ITERATIONS &&
      p >= 1 &&
      p <= MAX_ARGON2_PARALLELISM
    );
  },
  verify: (password, phc) => argon2Verify(phc, password).catch(() => false),
};
```

### scrypt

Feed the strictly read parameters and salt/hash bytes to your scrypt dependency
and compare. passlib writes its scrypt salt and hash in a base64 variant with
`.` in place of `+`, so translate that first. scrypt needs about `128 × N × r` bytes, and `r × p` multiplies
its CPU time:

For Node.js, copy the strict PHC reader above into `scrypt.ts` and
append this verifier to that file.

```ts ignore
import { scrypt, timingSafeEqual } from "node:crypto";
import type { LegacyPasswordVerifier } from "@udibo/oauth2/identity/migration";

const MAX_SCRYPT_MEMORY_BYTES = 256 * 1024 * 1024;
const MAX_SCRYPT_BLOCK_SIZE = 32;
const MAX_SCRYPT_PARALLELISM = 4;

function scryptParams(phc: string) {
  const parsed = strictPhc(phc.replaceAll(".", "+"), /^scrypt$/, [
    "ln",
    "r",
    "p",
  ]);
  if (!parsed) return null;
  const { ln, r, p } = parsed.params;
  if (ln < 1 || ln > 30 || r < 1 || p < 1) return null;
  if (r > MAX_SCRYPT_BLOCK_SIZE || p > MAX_SCRYPT_PARALLELISM) return null;
  const N = 2 ** ln;
  if (128 * N * r > MAX_SCRYPT_MEMORY_BYTES) return null;
  return { salt: parsed.salt, hash: parsed.hash, N, r, p };
}

const scryptVerifier: LegacyPasswordVerifier = {
  id: "scrypt",
  canVerify: (phc) => scryptParams(phc) !== null,
  verify: (password, phc) =>
    new Promise((resolve) => {
      const params = scryptParams(phc);
      if (!params) return resolve(false);
      const { salt, hash, N, r, p } = params;
      scrypt(
        password,
        salt,
        hash.length,
        { N, r, p, maxmem: 128 * r * (N + p + 2) },
        (err, dk) => {
          resolve(!err && timingSafeEqual(dk, hash));
        },
      );
    }),
};
```

### When a verifier cannot check the password

A verifier that calls another system may sometimes decline to check at all: its
call budget is spent, a circuit breaker is open, or remote checking is switched
off (monitor-only) so no request is made. Report that by throwing `PasswordNotCheckedError` rather than resolving
`false`, so the attempt is not mistaken for a wrong password:

```ts
import {
  type LegacyPasswordVerifier,
  PasswordNotCheckedError,
} from "@udibo/oauth2/identity/migration";

declare const breaker: { isOpen(): boolean };
declare function checkOldSystem(
  password: string,
  phc: string,
): Promise<boolean>;

const oldSystemVerifier: LegacyPasswordVerifier = {
  id: "old-system",
  canVerify: (phc) => phc.startsWith("old-system$"),
  async verify(password, phc) {
    if (breaker.isOpen()) throw new PasswordNotCheckedError("breaker open");
    return await checkOldSystem(password, phc);
  },
};
```

`signIn` refuses that attempt exactly as it refuses a wrong password: the same
`null`, the same equalizing hash and the same `failedSignInFloorMs`. It does not
count the attempt toward the account lockout, so an attacker who drains your
budget cannot lock accounts they never guessed against, and it emits
`sign_in.failed` with reason `not_checked`, which you can alert on.

Throw it only when the password never left your process. Once you have sent it
to the other system, report that system's answer, and resolve `false` on a
timeout or a reply that is not a verdict: the other system may already have
counted the attempt, and some systems answer a correct password with a
follow-up challenge instead of a plain yes. Any other throw still counts as a
wrong password, and so does a `PasswordNotCheckedError` from a different copy
of the package than the one `IdentityService` runs from, because the service
recognizes it with `instanceof`.

With `DefaultAccountLockout`, the attempt is counted before the password is checked
and taken back afterwards through `LockoutStore.release`. An attempt refused
because the account is locked is taken back the same way. `MemoryLockoutStore`
implements it; for your own store, implement it as one atomic write, and run
`runLockoutStoreContractTests`. A lockout of your own takes the attempt back
through `releaseAttempt`.

`verifyLegacyPassword` rethrows `PasswordNotCheckedError` instead of resolving
`false`, so a dry run does not report an unchecked password as wrong.

## Bulk-importing your users

> **Handle the export as password material.** A foreign hash export is not a
> harmless identifier list — each hash is an offline-crackable representation of
> a real password. Move it over an encrypted channel, keep it out of logs and
> object storage, delete it once the import lands, and lock down (authn + authz)
> whatever endpoint performs the import — anyone who can write
> `legacyCredential` can set a password hash they control on any account.

Export your users from the old system and insert them with the foreign hash in
`legacyCredential` and no native credential. Nothing special is required — it's
your own insert:

```ts
declare const oldExport: {
  email: string;
  emailVerified: boolean;
  passwordHash: string;
}[];
declare const db: {
  users: { insert(row: Record<string, unknown>): Promise<void> };
};

for (const record of oldExport) {
  await db.users.insert({
    email: record.email,
    emailVerified: record.emailVerified,
    passwordHash: null, // native credential — filled on first login
    legacyCredential: record.passwordHash, // the foreign PHC/modular-crypt string
  });
}
```

Then set `legacyVerifiers` for the formats present in the export. As users sign
in, `legacyCredential` clears and `passwordHash` fills. You can optionally sweep
rows that still have a non-null `legacyCredential` after a cutoff and send those
users a password-reset link.

Before the cutover, do a dry-run validation pass with `verifyLegacyPassword` to
confirm your verifiers accept the exported hashes (against a known test
account).

## Users with no hash to import

When the old system cannot export a password hash, a user it still knows has no
account in your application yet. Set `resolveUnknownIdentifier` to check such a
sign-in against the old system and create the account on a match.
`IdentityService.signIn` calls it only when `findByIdentifier` finds no account,
and only after the sign-in throttle admits the attempt. It receives the trimmed
identifier and the password as submitted:

```ts
import {
  IdentityService,
  type IdentityUser,
  type IdentityUserStore,
  PasswordIdentityService,
} from "@udibo/oauth2/identity";

interface User extends IdentityUser {
  email: string;
}

declare const users: IdentityUserStore<User>;
declare function checkOldSystem(
  email: string,
  password: string,
  options: { signal: AbortSignal },
): Promise<{ email: string } | null>;

const passwords = new PasswordIdentityService();
const identity = new IdentityService({
  users,
  passwords,
  failedSignInFloorMs: 3_000,
  resolveUnknownIdentifier: async ({ identifier, password }) => {
    const profile = await checkOldSystem(identifier, password, {
      signal: AbortSignal.timeout(2_500),
    });
    if (profile?.email !== identifier) return null;
    return await users.create(
      { email: profile.email },
      await passwords.hash(password),
    );
  },
});
```

A user the resolver returns signs in only when `findByIdentifier` now finds
that same account for the identifier and its stored credential accepts the
submitted password, so create the account with that password. A locked account
is refused, and otherwise `sign_in.succeeded` is emitted. Returning `null` refuses. A throw refuses too and
is logged without its message, since that may echo the password. Every refusal
looks exactly like an unknown identifier with no resolver: the same `null`, the
same equalizing hash, the same `sign_in.failed` event with reason
`unknown_identifier`, and the same `failedSignInFloorMs` floor. A resolver that
did not check the password at all, under the same rule as a verifier
([when a verifier cannot check the password](#when-a-verifier-cannot-check-the-password)),
throws `PasswordNotCheckedError` instead: the refusal is the same, the event
reason is `not_checked`, and nothing is logged.

The resolver decides who the person is, so keep these in mind:

- **Raise the floor above the resolver.** Its running time adds to a refusal.
  Give the outbound call a deadline and set `failedSignInFloorMs` above that
  deadline plus two password hashes plus the account write: the slowest
  refusal is a create that fails after the old system accepted the password,
  followed by the service's own equalizing hash. Otherwise response time tells
  a caller which identifiers have no account yet, or that a guessed password
  works on the old system.
- **Bound the calls yourself.** There is no account to lock. The throttle is
  per identifier and exists only when you configure a sign-in rate limiter
  (`rateLimiter` or `rateLimiters.signIn`); it never
  stops one password tried across many identifiers, and under
  `protectionMode: "log-only"` it reports without blocking. Cap the resolver's
  total calls to the old system, and challenge bots at your route.
- **Return only the account you just created.** Match the old system's answer
  to the identifier in the same normalized form your store looks accounts up
  by. Create the account so that two concurrent first sign-ins produce one
  account, for example with a unique constraint on the identifier. On a
  conflict, throw or return `null`, never the existing row: the losing attempt
  is refused and the person signs in normally next time.
- **Carry over what the old system verified.** Mark the email verified only
  when the old system says it was.
- **Every call sends a plaintext password.** Send it only over HTTPS to a
  destination you control or trust, and keep it out of logs.

## Auditing the migration

Every upgrade emits a `password.upgraded` event carrying the `verifierId` that
matched, so you can watch migration progress through your existing `onEvent`
audit sink:

```ts
import { IdentityService } from "@udibo/oauth2/identity";
import type { IdentityUser, IdentityUserStore } from "@udibo/oauth2/identity";
import {
  type LegacyPasswordVerifier,
  pbkdf2Verifier,
} from "@udibo/oauth2/identity/migration";

interface User extends IdentityUser {
  email: string;
}

declare const users: IdentityUserStore<User>;
declare const bcryptVerifier: LegacyPasswordVerifier;
declare const metrics: {
  increment(name: string, tags: Record<string, string>): void;
};
declare const auditLog: { write(event: unknown): void };

const identity = new IdentityService({
  users,
  legacyVerifiers: [pbkdf2Verifier(), bcryptVerifier],
  onEvent: (event) => {
    if (event.type === "password.upgraded") {
      metrics.increment("auth.password_upgraded", { from: event.verifierId });
    }
    auditLog.write(event);
  },
});
```

## Move to another authorization server

Change the authorization server in two phases, each verified before the next
begins:

1. **Phase A: adopt the package with your current provider.** The application
   moves to `@udibo/oauth2` and still signs in where it does today.
   [Adopt the package with your current provider](adopt-with-your-current-provider.md)
   covers it.
2. **Phase B: change the issuer and move the users.** Register the client
   with the new issuer. Verify the callback, API audience and scopes before
   switching traffic. Map accounts separately and plan how to end old
   sessions and handle outstanding refresh tokens.

In the public example
[`udibo/migrate-from-auth0-react`](https://github.com/udibo/migrate-from-auth0-react),
the
[step 1 to step 2 comparison](https://github.com/udibo/migrate-from-auth0-react/compare/step-1-udibo-package...step-2-udibo-idp)
changes `.env.example` and the browser test setup. The app, API and
package lock stay the same. Set `OAUTH_ISSUER`, `OAUTH_CLIENT_ID` and
`OAUTH_AUDIENCE` for the destination in your environment. The React app
reads all three values and its API reads the issuer and audience. Other
applications may need code changes. The later steps prepare user records
for import.

### Switch clients over

Plan for every client to get a new registration at the destination, with a new
client ID and, for a confidential client, a new secret. Client credentials
rarely move between authorization servers. Then move in this order:

1. **Register the new clients** at the destination, each with the grants,
   exact redirect URIs and scopes it uses today.
2. **Have each resource server accept tokens from both issuers** for the
   transition, as shown below.
3. **Move the clients one at a time.** Give a client its new issuer, ID and
   secret, deploy it, and check it before moving the next. Its users sign in
   again at the destination. An installed client has moved only when its users
   have updated it.
4. **Turn the old authorization server off** once the last client has moved
   and the refresh tokens it issued have expired or been revoked. Keep
   accepting its access tokens until the last one expires, then remove the
   second reader. If the old-token reader calls the old server, as
   introspection does, remove that reader before you turn the server off.

A resource server's `tokenService` is any object with a `getToken` method, so
accepting both issuers needs no second resource server. Chain a `JwksTokenReader`
for the destination with the reader you already use for the old tokens:

```ts
import type { TokenReader } from "@udibo/oauth2/server";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";

interface Client {
  id: string;
}

interface User {
  id: string;
}

declare const previousTokens: TokenReader<{ client: Client; user: User }>;
declare const previousClientIds: string[];

const destinationTokens = new JwksTokenReader<{ client: Client; user: User }>({
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  getClient: (claims) => ({ id: String(claims.client_id) }),
  getUser: (claims) => ({ id: claims.sub }),
});

export const tokenReader: TokenReader<{ client: Client; user: User }> = {
  async getToken(accessToken) {
    let failure: unknown;
    try {
      const token = await destinationTokens.getToken(accessToken);
      if (token) return token;
    } catch (error) {
      failure = error;
    }
    try {
      const previous = await previousTokens.getToken(accessToken);
      if (previous && previousClientIds.includes(previous.client.id)) {
        return previous;
      }
    } catch (error) {
      failure ??= error;
    }
    if (failure !== undefined) throw failure;
    return undefined;
  },
};
```

Return `tokenReader` as the `tokenService` from the resource server's
`resolve`, as in [Protect an API](protect-an-api.md).

- **The destination's reader goes first, and one issuer's outage must not
  refuse the other's tokens.** `JwksTokenReader` returns `undefined` for a
  token that is not a JWT without a network request. A JWT from the old issuer
  still makes it load the destination's keys, though, and it throws when it
  cannot. Catch each reader's error, try the other, and rethrow only when
  neither accepted the token, so a down issuer is still reported as
  unavailable rather than as a bad token.
- **Check the audience on both branches.** `JwksTokenReader` requires the
  audience you configure. If the old tokens name no audience, limit that
  branch to the clients this API serves, as `previousClientIds` does.
- **The same person has two subjects during the transition.** Each issuer
  names the user by its own identifier. Map them wherever the API stores data
  per user.
- **Scopes can differ between the two issuers.** An API that checks scopes
  accepts each issuer's for the transition.

This guide documents the package's password-verification API and how its
resource server accepts two issuers. Export
availability, account provisioning, and migration into Udibo's hosted service
are outside this package; see
[Move an existing application to Udibo](https://www.udibo.com/docs/identity/migrate)
for user import and a coordinated cutover.
