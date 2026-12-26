# Manual Ruby measurements

From ruby/ with the development bundle installed, run

```sh
bundle exec ruby benchmark/oauth.rb
bundle exec ruby benchmark/oauth.rb bearer dpop
```

Pass one or more of bearer, signature, dpop, code, refresh, credentials,
cookie, missing, broken, expired, password, load and memory to select cases.
Run serially. Benchmark measures seconds per operation with fresh fixtures
per batch. After warmup, mean reports operations per second for consecutive
batches within 5%. Repeat unstable cases. Record Ruby, OpenSSL, OS and CPU.

Bearer uses an already fetched ES256 JWKS. Signature isolates verification.
DPoP proofs and one-use grant inputs are prepared outside timing. Grants
use a memory issuer, Basic client authentication and S256 for the code.
Cookie opens and updates an encrypted session. Password uses the default
password service. TracePoint runs separately on a fresh batch. It attributes
time to the next method return and includes tracing overhead.

Load times the median require in seven fresh interpreters per batch.
Memory shows request count, live heap slots and ObjectSpace bytes after GC
following warmup and every 10,000 bearer requests. Native allocations can
be invisible to ObjectSpace.
