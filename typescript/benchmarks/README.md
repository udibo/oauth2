# Manual OAuth benchmarks

From `typescript/`, install the locked workspace dependencies with
`pnpm install --frozen-lockfile`. Use Node 26 and run
`node --expose-gc benchmarks/oauth.ts`. Append one or more case names to
select them. For a separate CPU profile, use
`node --cpu-prof benchmarks/oauth.ts bearer` and open the resulting profile
in DevTools. This samples the main thread including setup. WebCrypto work
on worker threads can appear as idle time.

The runner uses Node's performance clock. It discards a warmup, runs one
operation at a time and reports throughput from mean latency for two
consecutive rounds within 5%. It fails after repeated unstable rounds.
Record Node, OpenSSL, OS and CPU with the output.

- `bearer`, `dpop` and `signature` compare warm JWKS authentication, bound
  tokens with single-use proofs, and ES256 verification alone. Requests
  and fresh proofs are prepared before timing.
- `code`, `refresh` and `credentials` measure the token endpoint including
  Basic authentication and opaque issuance against fresh memory stores.
  Seeding one-use credentials is outside timing.
- `cookie` decrypts and updates a session. `missing`, `broken` and `expired`
  authenticate requests and check the expected exception class.
- `password` uses the default PBKDF2 work factor separately. `load` times
  importing the server source entry point in seven fresh processes per
  round and uses the median, excluding process launch.
- `memory` warms up with 10,000 bearer checks then samples process and V8
  memory after collection every 10,000 checks through 100,000.
