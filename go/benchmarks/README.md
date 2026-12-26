# Manual benchmarks

Run from `go/` with Go 1.26. Pass the file name explicitly to compile with
the checkout's module and locked dependencies. The nested module boundary
keeps these files out of the published module and the regular test suite.

```sh
go test -run '^$' -bench '^BenchmarkOAuth$' -benchmem -count 5 benchmarks/oauth_test.go
go test -run '^$' -bench '^BenchmarkOAuth$/^SixteenKeys$' -cpuprofile cpu.prof -o bench.test benchmarks/oauth_test.go
go tool pprof -top bench.test cpu.prof
go test -run '^$' -bench '^BenchmarkRetained$' -benchtime=100000x -memprofile heap.prof -o bench.test benchmarks/oauth_test.go
go tool pprof -inuse_space -top bench.test heap.prof
go build -o load-oauth benchmarks/load.go
GODEBUG=inittrace=1 ./load-oauth
```

Discard the first round and repeat individual cases until two consecutive
ns/op results differ by under 5%. Divide one billion by their mean to get
operations per second. Run profiles separately. Record OS, CPU and Go version.
Go initializes statically linked packages before main. Compare the init trace
with a binary containing only an empty main. The trace omits packages with no
runtime initialization.

Bearer and DPoP authenticate ES256 access tokens with an already fetched JWKS.
SixteenKeys puts the matching key last. Signature verifies the prehashed
signing input. The DPoP proofs are fresh and made before timing. Code,
Refresh and Credentials send Basic-authenticated requests to the token
endpoint with an in-memory token store. The fixture compares SHA-256 client
secret digests and seeds one-use credentials before timing. Password measures
the production password work factor separately. Cookie opens and seals one
session. Missing, Broken and Expired check the specific protocol refusal.
Retained reports the change in live Go heap after GC over 100,000 bearer
requests following 10,000 warmup checks.
