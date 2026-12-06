# Fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the parsers
that read untrusted input: compact JWS (`jwt`), form and query bodies
(`form`), Basic auth headers (`basic_auth`), DPoP proofs (`dpop`), redirect
URIs and return-to paths (`redirect_uri`), PHC strings (`phc`), scope text
(`scope`), and the passkey CBOR, authenticator-data, COSE key and DER
signature readers (`passkey`, through the identity crate's `fuzzing` module,
which exists only under cargo-fuzz's `--cfg fuzzing`). Each target also asserts the parser's invariants, such as a
matched wildcard redirect URI staying on its registered host.

This crate is its own workspace, so the library's builds never compile it.
It needs a nightly toolchain and `cargo install cargo-fuzz`.

```sh
./run.sh 30                 # every target for 30 seconds, as pull requests do
cargo +nightly fuzz run -O dpop corpus/dpop -- -max_total_time=600
```

`seed.ts` writes `corpus/<target>/` from `conformance/vectors/`. A crash
leaves its input in `artifacts/<target>/`; replay it with
`cargo +nightly fuzz run -O <target> artifacts/<target>/<file>`.
CI runs every target for 30 seconds on each pull request that touches
`rust/` and for 10 minutes nightly.
