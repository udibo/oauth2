# Add MFA

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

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
| `MfaService`      | The crate     | Enrollment, verification, replay refusal, recovery codes, throttling |
| A pending sign-in | You           | Holds "passed the password, owes a code" between two requests        |
| Your session      | You           | Starts only after the code verifies                                  |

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

TOTP secrets are symmetric keys: encrypt them at rest. Prove your store with
`run_mfa_store_contract_tests!` from `udibo-oauth2-testing` (see
[Test your integration](testing.md#check-your-own-stores)).

## Build the service

```rust
use std::sync::Arc;
use std::time::Duration;

use udibo_oauth2_identity::mfa::{MemoryMfaStore, MfaService};
use udibo_oauth2_identity::rate_limit::{DefaultRateLimiter, MemoryRateLimitStore};

let mfa = MfaService::new(Arc::new(MemoryMfaStore::new())).with_rate_limiter(Arc::new(
    DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()))
        .with_limit(5)
        .with_window(Duration::from_secs(5 * 60)),
));
# let _ = mfa;
```

A six-digit code has a million values, so the service always throttles
guesses per user. Without `with_rate_limiter` it counts 10 per user per 15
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

```rust
use std::sync::Arc;
use std::time::SystemTime;

use udibo_oauth2_identity::mfa::{
    MemoryMfaStore, MfaEnrollmentConfirmation, MfaService, MfaVerification, TotpKey,
    TotpSettings, generate_totp_code,
};

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let mfa = MfaService::new(Arc::new(MemoryMfaStore::new()));

// Request 1: the enrollment screen.
let start = mfa.start_enrollment("user-1", "Example", "ada@example.com").await?;
let qr_code_text = start.otpauth_uri.expose_secret();
# assert!(qr_code_text.starts_with("otpauth://totp/Example:"));

// The user's authenticator app computes this from the QR code.
let code = generate_totp_code(
    TotpKey::Base32(start.base32.expose_secret()),
    SystemTime::now(),
    &TotpSettings::default(),
)?;

// Request 2: the user types the code to confirm.
let MfaEnrollmentConfirmation::Confirmed { recovery_codes } =
    mfa.confirm_enrollment("user-1", &code).await?
else {
    return Err("wrong code: ask again".into());
};
assert_eq!(recovery_codes.len(), 10);

// The same code cannot be used twice.
let replayed = mfa.verify("user-1", &code, None).await?;
assert!(matches!(replayed, MfaVerification::Failed(_)));
# Ok(())
# }
```

`enrollment_status` answers `None`, `Pending` or `Active`; when it is
`Pending`, show the same QR code again rather than minting a new secret.
`start_enrollment` refuses with `mfa_already_enrolled` while a confirmed
secret exists: replacing one takes `disable` first, behind a fresh sign-in.

## The challenge: one gate for every sign-in path

`verify` is the whole challenge API. The work is where you call it:

**Put the gate before the session, not after it.** After the password (or a
sign-in link, a code, or an external provider) the user has passed the first
factor but is not signed in. Hold that state in a short-lived, single-use
pending sign-in, such as a sealed `HttpOnly` cookie scoped to the challenge
path with a server-side expiry, and start the session only after `verify`
succeeds. A session that exists before the code is a session an attacker can
use.

```rust
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use udibo_oauth2::crypto::{SealKey, seal_json, unseal_json};
use udibo_oauth2_identity::mfa::{MfaService, MfaVerification};

#[derive(Serialize, Deserialize)]
struct PendingSignIn {
    user_id: String,
    expires_at: u64,
}

fn unix_seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

/// After the first factor: the value of the pending sign-in cookie.
fn begin_challenge(key: &SealKey, user_id: &str) -> Result<String, serde_json::Error> {
    let expires_at = unix_seconds(SystemTime::now() + Duration::from_secs(5 * 60));
    seal_json(key, &PendingSignIn { user_id: user_id.to_owned(), expires_at })
}

/// The challenge form's handler: the user to start a session for, or None.
async fn finish_challenge(
    mfa: &MfaService,
    key: &SealKey,
    cookie: &str,
    code: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let Some(pending) = unseal_json::<PendingSignIn>(key, cookie) else { return Ok(None) };
    if pending.expires_at < unix_seconds(SystemTime::now()) {
        return Ok(None);
    }
    // Look the user up again here: an account disabled since the first
    // factor must not finish signing in.
    match mfa.verify(&pending.user_id, code, None).await? {
        MfaVerification::Totp | MfaVerification::Recovery { .. } => Ok(Some(pending.user_id)),
        _ => Ok(None),
    }
}
# let _ = (begin_challenge, finish_challenge);
```

Clear the pending cookie when the challenge succeeds, and protect the form
with the same CSRF defense as your other forms.

**Send every sign-in method through the same gate.** Password sign-in, email
codes and links, passkeys used as a first factor and external providers all
end with "this is user X". Each must ask `mfa.is_enrolled(user_id)` before it
starts a session. A second factor that only the password form enforces is one
an attacker routes around with "email me a link". With `IdentityRoutes`, put
the check in `on_authenticated`.

## TOTP versus recovery codes

`verify(user_id, code, None)` tries the code as TOTP first, then as a recovery
code. When your form knows which one the user is entering, say so with
`udibo_oauth2_identity::events::MfaMethod`:
`Some(MfaMethod::Totp)` on the authenticator field means a mistyped entry can
never burn a recovery code, and the "use a recovery code" screen passes
`Some(MfaMethod::Recovery)`.

A recovery code works once. `MfaVerification::Recovery` reports
`remaining_recovery_codes`; when it runs low, suggest a new set.
`regenerate_recovery_codes` replaces the whole set, so every earlier code
stops working.

A refusal with `MfaFailureReason::Replayed` was a correct code for a time
step already used: an intercepted code or a double submission. The
`mfa.verify.failed` event carries the reason, so alert on it apart from
typos.

## Step-up for the dangerous routes

Disabling MFA and regenerating recovery codes are what an account takeover
wants most. Ask for fresh proof in front of both. Either check how long ago
the session signed in with `session::is_recently_authenticated`, or collect
a password or code in the same request as the action, which is stricter.
Throttle step-up on the same limiter the challenge uses.

## How MFA interacts with reset and lockout

- **A password reset does not remove MFA.** The second factor still applies
  at the next sign-in, so someone with access to the user's mailbox cannot
  reset their way past it.
- **A wrong code never locks the account.** Lockout counts wrong passwords;
  MFA failures are throttled per user instead, so nobody can lock a victim out
  by typing bad codes.
- **Losing both factors needs a support path.** The crate has no "email me
  past MFA" flow on purpose, since that reduces MFA to owning the mailbox.
  Build an identity-checked support process that calls `disable`, and audit
  the `mfa.disabled` event.

## Say how the user signed in

Tell the authorization server which methods the sign-in used, so ID tokens
and access tokens carry them: set `authentication_context` on `Authenticated`
in your `AuthenticateUser` hook, with `amr` such as `["pwd", "otp"]` (RFC 8176)
and the `auth_time` of the sign-in. An API can then require a second factor
for sensitive routes.

## Before going live

- Encrypt TOTP secrets at rest, and run `run_mfa_store_contract_tests!`
  against your store.
- Throttle verification with a limiter shared by every instance.
- Gate session creation behind the challenge on every sign-in path.
- Put `disable` and `regenerate_recovery_codes` behind step-up.
- Show recovery codes once, and never log them.
