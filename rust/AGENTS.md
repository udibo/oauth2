# Rust agent instructions

This directory is the Rust port of `@udibo/oauth2` (the repository root's
`AGENTS.md` covers the layout): a Cargo workspace whose crates keep the
TypeScript package's protocol behavior and concept names, with an idiomatic
Rust API. Run every command from `rust/`.

| Crate | Holds |
| --- | --- |
| `udibo-oauth2` | Models, resource server, authorization server, client and BFF, one feature per role (`resource`, `authorization`, `client`, `bff`, `public-suffix`, `reqwest`) |
| `udibo-oauth2-identity` | Sign-in, MFA, passkeys, external identity providers and migration; always on aws-lc-rs |
| `udibo-oauth2-axum` | axum adapters, one feature per role |
| `udibo-oauth2-testing` | Test helpers for applications: in-memory stores, fixed clocks, token builders |
| `udibo-oauth2-cli` | The `udibo-oauth2` binary |
| `udibo-oauth2-conformance` | The conformance harnesses `conformance/` drives (unpublished; bins `harness` and `client-harness`) |
| `udibo-oauth2-docs` | Runs every Rust code block in `docs/` as a doc test (unpublished; add a guide's `include_str!` to its `lib.rs`) |
| `examples/*` | Runnable examples, ports of `typescript/examples/` (`publish = false`) |

Port a module by [`PORTING.md`](PORTING.md): its workflow, naming rule,
pattern map, traps and review rule. [`EXPORTS.md`](EXPORTS.md), generated from
`porting/export-map.json`, says where each TypeScript export lives in Rust.

## Gates

CI (`.github/workflows/rust.yml`) runs each of these, and the `Rust CI` job
fails when any of them does. Run the ones your change reaches before pushing:

- `cargo fmt --all --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features` (unit, integration and doc tests)
- `cargo test --workspace --exclude udibo-oauth2-identity --exclude udibo-oauth2-cli --exclude udibo-oauth2-docs --no-default-features --features rust-crypto`
- `cargo hack check --workspace --all-targets --feature-powerset --depth 2 --at-least-one-of aws-lc-rs,rust-crypto` (a pull request adds `--exclude-features aws-lc-rs,fips`; `main` checks them all)
- `cargo +1.88 check --workspace --all-features` (the MSRV, `rust-version` in `Cargo.toml`)
- `cargo build -p udibo-oauth2 --target wasm32-unknown-unknown --no-default-features --features rust-crypto,resource,client`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --no-deps`
- `cargo deny check`
- `node scripts/release-age.ts` and `node --test scripts/*.test.ts`
- `cargo llvm-cov --workspace --features <NON_FIPS from rust.yml> --all-targets --ignore-filename-regex '<as in rust.yml>' --lcov --output-path lcov.info`,
  then `node scripts/coverage-floor.ts lcov.info`: line coverage per published
  crate and in total stays at or above `coverage-floors.json`. Raise a floor
  when your tests raise a crate; never lower one to merge
- `node scripts/contract-coverage.ts --language rust`, run from `typescript/`
  after `pnpm install`: every case in `conformance/contracts/` needs a Rust
  test tagged `[contract:<id>]`, or a line in
  `conformance/contracts/untested/rust.yaml`
- `node scripts/export-map.ts --check`, which also runs when a pull request
  changes only `typescript/src/`: a new TypeScript export needs a row in
  `porting/export-map.json` (or a match from its rules) before it merges

CI sets `CARGO_BUILD_WARNINGS=deny`, so a compiler or Cargo warning fails the
build; set it locally to match.

## Rules

- Edition 2024 on Rust 1.100 or later for development; the published MSRV is
  1.88. Raise the MSRV only when a dependency or language feature needs it, in
  `Cargo.toml` and the `MSRV` variable in `rust.yml` together.
- Lints live in `[workspace.lints]`: `unsafe_code` is forbidden, every public
  item needs docs, and `unwrap`, `expect`, `panic!` and slice indexing are
  denied outside tests (`clippy.toml` allows them in tests). Untrusted input
  must never panic; return an error.
- Crypto goes through the crate's crypto provider, never a backend crate
  directly; the one exception is the identity crate's `bcrypt`, `argon2`
  and `scrypt` features, hashes the provider does not have. `aws-lc-rs` is
  the default backend, `fips` selects its FIPS module (its build needs Go and
  Perl, so CI builds it on Linux only), and `rust-crypto` is for wasm32.
  Backends are additive: with both enabled, aws-lc-rs is used; with neither,
  the crate fails to compile with a message naming the features.
- `resource` and `client` must keep building for `wasm32-unknown-unknown` with
  `rust-crypto`; the `wasm` job checks it.
- New dependencies go in `[workspace.dependencies]` and must pass
  `cargo deny check`. Cargo 1.100+ skips versions under 3 days old when it
  resolves (`.cargo/config.toml`), and `scripts/release-age.ts` refuses any in
  `Cargo.lock`, matching the TypeScript package's `minimumReleaseAge`. Never
  lower the age; an exact-version exemption for an urgent advisory fix goes in
  `release-age-exemptions.json` with the founder's approval and a reason. Udibo's
  own crates pass by exact name (`UDIBO_CRATES`), as `@udibo/*` does in pnpm.
- `Cargo.lock` is committed, so CI and contributors build the same graph.
- Breaking changes are expected before 1.0. release-plz runs
  cargo-semver-checks against crates.io when it releases and picks the
  version bump from it; pull request CI does not run it.
- Releases are automatic, like TypeScript's: after Rust CI passes on main,
  `.github/workflows/rust-release.yml` bumps each crate with a `feat`, `fix`,
  `perf`, `revert`, `chore(deps)` or breaking commit since its last release
  (`release-plz.toml`), commits the versions and `CHANGELOG.md` files, then
  starts itself again by `workflow_dispatch`, and that run publishes:
  crates.io trusted publishing refuses the `workflow_run` trigger. If a
  publish fails, running the workflow on main (on request) publishes what is
  unpublished.
  `test:`, `ci:`, `docs:` and other `chore:` commits release
  nothing. Each published crate's `exclude` keeps `tests/` and `tests.rs`
  out, so changing only those never releases it. Releases stay off unless the
  repository variable `RUST_RELEASE_ENABLED` is `true`. Never publish by hand
  or change that variable without an explicit request. Rust commits never cut a TypeScript
  release: semantic-release counts only `typescript/`, `spec/` and
  `conformance/`.
