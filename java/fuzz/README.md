# Fuzz targets

[Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) targets for the
parsers that read untrusted input, named and scoped as `rust/fuzz`'s:
compact JWS (`jwt`), form bodies with the authentication request and scope
inside them (`form`), Basic auth headers (`basic_auth`), DPoP proofs
(`dpop`), redirect URIs and return-to paths (`redirect_uri`), PHC strings
(`phc`), scope text (`scope`), and the passkey CBOR, authenticator-data,
COSE key and DER signature readers (`passkey`). Each target also checks the
parser's invariants, such as a matched redirect URI staying on its
registered loopback host and a return-to path staying on the origin.

Each target is a class with `public static void fuzzerTestOneInput(byte[])`
in the package of the code it reads, so it reaches package-private parsers.
The project is internal and never published.

```sh
./gradlew :fuzz:fuzz                      # every target for 30 seconds
./gradlew :fuzz:fuzz -PfuzzSeconds=600    # every target for 10 minutes
./gradlew :fuzz:fuzz_dpop                 # one target
```

`seedCorpus` writes `build/fuzz/corpus/<target>/` from
`conformance/vectors/`, as `rust/fuzz/seed.ts` does. A finding leaves its
input and a Java reproducer in `build/fuzz/artifacts/<target>/`.
`FuzzSeedsTest` runs every target over its seeds and random bytes in the
normal build. CI fuzzes every target for 30 seconds on each pull request
that touches `java/`, and for 10 minutes nightly
(`.github/workflows/java-fuzz-nightly.yml`).

Jazzer's JUnit integration is built for JUnit 5, and the build runs JUnit 6,
so the targets use Jazzer's standalone driver instead of `@FuzzTest`.
