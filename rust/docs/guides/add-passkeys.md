# Add passkeys

For blocks without their own project, use the
[guide test manifest and `example.md`](../quickstart.md#run-guide-snippets-as-rust-documentation-tests).

Passkeys (WebAuthn) let users sign in with a key their device holds,
unlocked by a fingerprint, face or PIN. They cannot be phished: the browser
signs only for the site the passkey was made for. `PasskeyService` runs the
registration and sign-in ceremonies over stores you own, and leaves sessions
and account policy to you.

This builds on [Add login over your database](add-login.md). Passkeys work as
the only sign-in, beside a password, or as a second factor.

## What the crate decides for you

- Every passkey is discoverable, so the browser can offer it without a
  username first.
- Attestation is never requested. A statement an authenticator volunteers is
  ignored; you cannot learn the device make, and you don't need it.
- User verification (PIN or biometric) is asked for and reported, but not
  required, so a security key without a PIN still works as a second factor.
  `with_user_verification(UserVerification::Required)` refuses one that did
  not verify the user; use it when a passkey is the only factor.
- Each challenge is single use and expires after five minutes.
- At most 25 passkeys per user (`with_max_passkeys_per_user`).

## How the pieces fit

| Piece                   | Who writes it | What it does                                                        |
| ----------------------- | ------------- | ------------------------------------------------------------------- |
| `PasskeyRelyingParty`   | You           | Your RP ID and the origins a response may come from                 |
| `PasskeyStore`          | You           | Keeps each user's passkeys                                          |
| `PasskeyChallengeStore` | You           | Holds each ceremony's challenge until it finishes                   |
| `PasskeyService`        | The crate     | Builds the browser options, verifies responses, records each use    |
| Browser code            | You           | Calls `navigator.credentials.create()` and `.get()` with the options |

## Choose the relying party

The RP ID is the host your passkeys are bound to, such as `example.com` or
`login.example.com`. It is permanent: changing it orphans every passkey.
Configure it, never read it from a request's `Host` header. List every
origin your sign-in pages run on; a response from any other origin is
refused, and that check is what stops phishing.

```rust
use udibo_oauth2_identity::passkeys::PasskeyRelyingParty;

let relying_party =
    PasskeyRelyingParty::new("example.com", "Example", ["https://example.com"])?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

An RP ID of `example.com` lets passkeys work on its subdomains too; list each
subdomain's origin. A ceremony inside an iframe on another site is refused
unless you name that site with `with_top_origins`.

To sign in on a domain outside the RP ID, such as a customer's own domain,
list its origin in `with_related_origins` and serve the same origins in the `origins` array of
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
  the service read, and answers `false` when the passkey is gone, so a
  removed passkey cannot finish one last sign-in.
- `PasskeyChallengeStore::take` removes and returns the challenge in one
  step (`GETDEL`), so a challenge is spent once.

Prove them with `run_passkey_store_contract_tests!` and
`run_passkey_challenge_store_contract_tests!` from `udibo-oauth2-testing`.

## Register and sign in

Each ceremony has a start and a finish. The start answers options for the
browser and a `ceremony_id`; keep the id bound to the browser (an `HttpOnly`
cookie or your server session) and pass it to the finish. The options and
responses are `serde` types in the WebAuthn JSON shape, so send them to the
browser as JSON and read its answer back the same way.

This example plays the browser with the software authenticator from
`udibo-oauth2-testing`, so it runs as written:

```rust
use std::sync::Arc;

use udibo_oauth2_identity::passkeys::{
    FinishPasskeyAuthentication, MemoryPasskeyChallengeStore, MemoryPasskeyStore,
    PasskeyRegistration, PasskeyRelyingParty, PasskeyService, PasskeyUser, PasskeyVerification,
};
use udibo_oauth2_testing::passkeys::TestPasskeyAuthenticator;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let relying_party =
    PasskeyRelyingParty::new("example.com", "Example", ["https://example.com"])?;
let passkeys = PasskeyService::new(
    Arc::new(MemoryPasskeyStore::new()),
    Arc::new(MemoryPasskeyChallengeStore::new()),
);
let browser = TestPasskeyAuthenticator::new("https://example.com");

// Registration, for a user who is signed in. The user handle is your stable
// user id: keep personal data out of it.
let user = PasskeyUser::new("user-1", "ada@example.com")?.with_display_name("Ada");
let started = passkeys.start_registration(&relying_party, &user).await?;
// Send `started.options` to the browser for navigator.credentials.create().
let response = browser.register(&started.options, Default::default())?;
let registered = passkeys
    .finish_registration(&relying_party, &started.ceremony_id, "user-1", &response, Some("Laptop"))
    .await?;
assert!(matches!(registered, PasskeyRegistration::Registered { .. }));

// Sign-in, with no username: the browser offers the passkeys it holds.
let started = passkeys.start_authentication(&relying_party, None).await?;
// Send `started.options` to the browser for navigator.credentials.get().
let response = browser.authenticate(&started.options, Default::default())?;
let verified = passkeys
    .finish_authentication(
        &relying_party,
        &started.ceremony_id,
        &response,
        FinishPasskeyAuthentication::default().with_rate_limit_key("203.0.113.7"),
    )
    .await?;
let PasskeyVerification::Verified { user_id, user_verified, .. } = verified else {
    return Err("tell the person only that the passkey did not work".into());
};
assert_eq!(user_id, "user-1");
// Check the account is still active and apply your MFA policy, then start
// the session for `user_id`.
# let _ = user_verified;
# Ok(())
# }
```

Call `start_registration` only for a user who has just proved who they are:
right after sign-up, or behind a fresh sign-in. Adding a passkey to a
hijacked session gives the attacker a permanent way in.

`finish_authentication` never starts a session. Like a password, a verified
passkey only tells you who this is; the account checks, the MFA gate and the
session are yours. On a refusal, say only that the passkey did not work; the
`PasskeyVerifyFailureReason` is for your logs.

Throttle anonymous sign-ins with `with_rate_limiter` on the service and a
key per client (`with_rate_limit_key`, such as the client's IP address).
Credential ids are never used as keys, since anyone can make one up.

### Autofill

With a discoverable passkey, the browser can offer it in the username field's
autofill. Start an authentication with no user when the sign-in page loads,
and call `navigator.credentials.get()` with `mediation: "conditional"` and
the options; add `autocomplete="username webauthn"` to the field. The finish
is the same call as above.

## Choose the signature algorithms

The default is Ed25519, ES256 and RS256, which every current authenticator
supports. `with_algorithms` lets you change the list, for example to put the
post-quantum ML-DSA algorithms first as authenticators adopt them:

```rust
use std::sync::Arc;

use udibo_oauth2_identity::passkeys::{
    MemoryPasskeyChallengeStore, MemoryPasskeyStore, PasskeyAlgorithm, PasskeyService,
};

let passkeys = PasskeyService::new(
    Arc::new(MemoryPasskeyStore::new()),
    Arc::new(MemoryPasskeyChallengeStore::new()),
)
.with_algorithms(&[
    PasskeyAlgorithm::MlDsa65,
    PasskeyAlgorithm::EdDsa,
    PasskeyAlgorithm::Es256,
    PasskeyAlgorithm::Rs256,
])?;
# let _ = passkeys;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Removing an algorithm locks out users whose passkeys use it, so only add to
the list once passkeys exist.

## Use a passkey as the second factor

After the first factor, start the authentication for that user and finish it
with `for_user`: only that user's passkeys are offered, and a passkey of
anyone else is refused.

```rust
# async fn second_factor(
#     passkeys: &udibo_oauth2_identity::passkeys::PasskeyService,
#     relying_party: &udibo_oauth2_identity::passkeys::PasskeyRelyingParty,
#     response: &udibo_oauth2_identity::passkeys::PasskeyAuthenticationResponse,
# ) -> Result<(), Box<dyn std::error::Error>> {
use udibo_oauth2_identity::passkeys::{FinishPasskeyAuthentication, PasskeyVerification};

// The user from the pending sign-in, after the password checked out.
let user_id = "user-1";
let started = passkeys.start_authentication(relying_party, Some(user_id)).await?;
// ... the browser answers `started.options` with `response` ...
let verified = passkeys
    .finish_authentication(
        relying_party,
        &started.ceremony_id,
        response,
        FinishPasskeyAuthentication::default().for_user(user_id),
    )
    .await?;
let passed = matches!(verified, PasskeyVerification::Verified { .. });
# let _ = passed;
# Ok(())
# }
```

`start_authentication` with a user fails with `passkey_not_registered` when
the user has no passkey, so check `list_passkeys` first and offer another
factor. The pending sign-in rules from [Add MFA](add-mfa.md#the-challenge-one-gate-for-every-sign-in-path)
apply: no session until the second factor passes.

## Manage passkeys

`list_passkeys`, `rename_passkey` and `remove_passkey` back a "your passkeys"
page; each takes the signed-in user's id and refuses a passkey that isn't
theirs. Put removal behind a fresh sign-in, and refuse it yourself when it
would leave the account with no way to sign in. Show each passkey's name,
creation and last-used time; `Passkey::backed_up` says whether it syncs
between devices.

## Say how the user signed in

Report the passkey in the token's authentication context: `amr` of
`PASSKEY_AMR` (`"pop"`, proof of possession), plus `"mfa"` when
`user_verified` is true or the passkey followed a factor of another kind. A
user-verified passkey is multi-factor on its own; one without verification
proves possession only. Don't claim `"hwk"`: without attestation you cannot
tell a hardware-bound key from a synced one. Set it on `Authenticated` in your
`AuthenticateUser` hook, as [Add MFA](add-mfa.md#say-how-the-user-signed-in)
describes.

## Test it

`TestPasskeyAuthenticator` from `udibo-oauth2-testing` (feature `identity`)
creates real keys and signs real responses, as above, so route tests can
register and sign in without a browser. It can also pretend to be a
non-verifying key (`with_user_verified(false)`), a synced passkey, or a key
on another origin, to test refusals.
