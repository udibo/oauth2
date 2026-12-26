# Manual Java benchmark

Use a JDK 21 or later. From `java/` on Linux or macOS:

```sh
./gradlew :conformance:installDist
libs='conformance/build/install/conformance/lib/*'
javac -cp "$libs" -d build/benchmarks benchmarks/OAuthBench.java
for mode in bearer signature dpop code refresh credentials cookie missing broken expired password memory; do
  java -Xmx512m -cp "build/benchmarks:$libs" OAuthBench "$mode"
done
for i in {1..20}; do java -cp "build/benchmarks:$libs" OAuthBench load; done
```

Use a fresh JVM for each case. For a separate profile add
`-XX:StartFlightRecording=filename=bearer.jfr,settings=profile` before
`-cp`. Inspect the recording with `jfr view hot-methods bearer.jfr`.
The recording includes setup. Record OS, CPU and JDK version with results.

The driver uses System.nanoTime and serial batches with three warmup rounds.
It prints the operations per second from the mean latency of consecutive
rounds within 5%. Rerun unstable cases. Load reports nanoseconds for first
initialization of ResourceServer after VM startup. Compare successive
fresh JVMs after discarding warmup. Memory reports used Java heap after
requesting GC at baseline and every 10,000 calls following warmup.

The API checks ES256 tokens after fetching the JWKS once. DPoP proofs and
requests are prepared ahead of time. Signature isolates JCA verification.
The issuer uses Basic authentication, opaque grants and memory services,
including S256 PKCE for codes. Cookie reads and updates an encrypted
session. Refusals check the error code. Password measures the production
password service separately.
