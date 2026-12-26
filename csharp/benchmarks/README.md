# Manual .NET measurements

From csharp/ use the .NET 10 SDK to build a file-based app outside the
solution. Run one case per process. For example, in Bash

```sh
dotnet build benchmarks/OAuth.cs -c Release -o /tmp/oauth-bench
app=/tmp/oauth-bench/OAuth.dll
for mode in bearer signature dpop code refresh credentials cookie missing broken expired password memory; do
  dotnet "$app" "$mode"
done
for i in {1..25}; do dotnet "$app" load; done
dotnet-trace collect --profile dotnet-sampled-thread-time -o refresh.nettrace -- dotnet "$app" refresh
dotnet-trace report refresh.nettrace topN
```

The optional profiler includes setup and waiting threads. Run it separately.
Record CPU, OS, SDK and runtime version. Stopwatch reports nanoseconds per
operation after warmup. Mean reports operations per second over consecutive
batches within 5%. Rerun unstable cases. Load times assembly and ResourceServer
type resolution after runtime startup. Discard the first process and compare
adjacent samples. Memory measures managed bytes after collection every 10,000
warm bearer checks.

The API uses a preloaded ES256 JWKS and fresh, prebuilt DPoP proofs. Signature
isolates verification. Grants use Basic authentication and memory stores
with separate inputs and S256 for the code. Cookie opens and updates an
encrypted session. Password uses the default identity service separately.
