# Manual Rust measurements

From rust/ build this example in the unpublished conformance crate.
On Linux with Bash, run

```sh
cargo build --locked --release -p udibo-oauth2-conformance --example oauth_bench
app=target/release/examples/oauth_bench
for mode in bearer signature dpop code refresh credentials cookie missing broken expired password memory; do
  "$app" "$mode"
done
for i in {1..30}; do time "$app" --startup; done
perf record -g -- "$app" bearer
perf report
```

Use a separate profile run. It includes fixture construction and signing.
Record CPU, OS and rustc version. The serial Instant batches show seconds
per operation after warmup. Mean reports operations per second from two
consecutive batches within 5%. Rerun unstable cases. Rust statically links
this library. The startup flag exits before Tokio starts, so fresh process
time includes the executable loader and shutdown. Compare consecutive
rounds of process medians after warmup. Memory reports Linux VmRSS after
warmup and every 10,000 bearer requests, including allocator reserves.

Bearer uses an already fetched ES256 JWKS. Signature isolates verification.
Fresh DPoP proofs and one-use inputs are prepared before timing. Grants
use an in-memory issuer, Basic authentication and S256 for codes. Cookie
opens and updates an encrypted session. Password uses default work factors.
