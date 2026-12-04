# Passkey spike: webauthn-rs against our passkey store contract

Spike for [#297](https://github.com/udibo/oauth2/issues/297), part of the Rust
port plan (#275). Scratch code: it is not the crate design and is not meant to
merge.

## Recommendation

**Keep the passkey store contract as it is, and do not build the Rust passkey
service on webauthn-rs or webauthn-rs-core.** Write a small WebAuthn verifier in
the Rust crate instead (client data, authenticator data, COSE keys, and the
signature check), running on the crate's own crypto provider (#296), and prove
it with the shared conformance suite and the TypeScript test authenticator.

Neither webauthn-rs crate can verify every passkey the TypeScript service
stores today:

| Question from #297 | webauthn-rs 0.6.2 (`Passkey` API) | webauthn-rs-core 0.6.2 | Own verifier |
| --- | --- | --- | --- |
| Stored fields round-trip (id, COSE key, counter, transports, backup flags, AAGUID) | No: credential state is its own serialized `Passkey` blob | Partly: `Credential` can be built from our row, but it does not return the raw COSE key or the AAGUID, so we parse `authData` ourselves anyway | Yes |
| Every passkey discoverable (`residentKey: required`) | No: passkey registration sends `requireResidentKey: false` | Yes | Yes |
| User verification preferred, so a security key without a PIN works as a second factor | No: UV is required, plus a `credProtect` UV-required request | Yes | Yes |
| Any user id up to 64 bytes as the user handle | No: user id must be a UUID | Yes | Yes |
| Ceremony challenge stored as just the challenge (our `PasskeyChallengeStore`) | No: needs `danger-allow-state-serialisation` and an opaque state blob | Only by rebuilding its private state types through serde, which can break in any minor release | Yes |
| ES256 and RS256 passkeys | Yes | Yes | Yes |
| EdDSA (Ed25519) passkeys, offered first by default in TypeScript | **No** (`SshPublicKeyEDUnsupported`) | **No** | Yes (aws-lc-rs; ed25519-dalek for WASM) |
| ML-DSA-44/65/87 passkeys | **No** (no such COSE algorithm) | **No** | Yes (aws-lc-rs 1.18+; `ml-dsa` crate for WASM) |
| Uses our crypto provider, including the `fips` feature | No: RustCrypto only, via `crypto-glue` | No | Yes |

The algorithm gap decides it. The TypeScript service offers EdDSA first, so an
authenticator that supports Ed25519 (many security keys do) registers an EdDSA
passkey. With webauthn-rs, that passkey can never sign in through the Rust
service, and ML-DSA passkeys would not either. Adopting webauthn-rs would mean
dropping EdDSA and ML-DSA from the TypeScript package, which removes a feature,
and FIPS customers would get passkey signatures checked outside the FIPS module.

An own verifier is a contained piece of work. With attestation never requested
or trusted, the server side of WebAuthn is the W3C verification steps
(WebAuthn Level 3, sections 7.1 and 7.2) over well-tested primitives the crypto
provider already has. The risk of getting a step wrong is real, and it is what
the conformance suite is for: every TypeScript passkey test becomes a shared
scenario, both languages run them, and the TypeScript test authenticator
supplies real signed responses for each algorithm.

## Contract changes

None to the stores: `Passkey`, `PasskeyChallenge`, `PasskeyStore` and
`PasskeyChallengeStore` stay as they are in both languages. Two verification
rules should be written into the shared spec and applied to both languages:

1. **Backup eligibility must not change.** WebAuthn Level 3 says a credential's
   backup-eligible flag is fixed. webauthn-rs refuses an assertion whose flag
   differs from the stored `multiDevice`; the TypeScript service does not check
   it today. Adopt the check in both (the stored field already exists).
2. **What happens to an attestation statement nobody asked for.** The
   TypeScript service relies on `@simplewebauthn/server` to check any statement
   an authenticator volunteers. Pin down the rule (accept `none`; for any other
   format, either verify its signature with the credential or leaf key, or
   ignore the statement) so both languages accept and refuse the same
   registrations. Browsers replace the statement with `none` when attestation
   is `none`, so this rarely matters in practice, but the conformance suite
   needs a single answer.

Not recommended: webauthn-rs's "UV ratchet", which refuses a non-verified
sign-in for a passkey that was verified at registration. The TypeScript
service deliberately reports UV rather than requiring it, and would need a new
stored field for it.

## What the spike shows

`cargo test` in this folder runs 9 tests. The Rust side is a minimal
`PasskeyService` over webauthn-rs-core with in-memory stores that hold exactly
the TypeScript fields. `bridge.ts` drives the TypeScript test authenticator
(`src/testing/passkey-authenticator.ts`) over stdin, so every ceremony uses
real signed responses.

- Rust registers and signs in a synced passkey with no username
  (discoverable), storing the raw COSE key, transports, AAGUID and backup flags
  the way TypeScript does.
- A security key without user verification works as a second factor, and a
  counter that goes backwards is refused as a possible clone.
- A challenge is single use, and a response from another origin is refused.
- A passkey registered in Rust signs in through the TypeScript
  `PasskeyService`.
- Passkeys registered by the TypeScript `PasskeyService`
  (`fixtures/typescript-passkeys.json`, written by `node fixtures.ts`) verify in
  Rust for ES256, synced and security-key, and fail for EdDSA
  (`SshPublicKeyEDUnsupported`) and ML-DSA-44 (`COSEKeyInvalidAlgorithm`).
- webauthn-rs refuses an EdDSA registration even when the service offers it.

Requires Rust 1.85 or later and Node 24.7 or later (ML-DSA fixtures), with the
repository's `pnpm install` done.

## Other crates looked at

- `webauthn_rp` 0.3.0: supports EdDSA, but no ML-DSA, RustCrypto only, and no
  release since April 2025.
- `passkey-types` (1Password): types for the authenticator side, not a relying
  party verifier.
