# Manual OAuth measurements

From `python/`, run `uv sync --locked` and `uv run python -m benchmarks.oauth`.
Append case names to run a subset. Run in a disposable checkout directory
if you already have profiles with these names. Each timed request case
writes `<case>.prof` from a separate cProfile pass. Inspect it with
`uv run python -m pstats bearer.prof` then enter `sort time` and `stats 20`.
For import attribution run `uv run python -X importtime -c "import udibo.oauth2"`.

The runner warms each operation and uses timeit on serial batches. It reports
throughput from the mean latency of two consecutive batches within 5%, or
fails if the measurement remains unstable. Record the CPU, OS, Python and
cryptography versions alongside results. Compare the same machine and case
with itself. On a busy host repeat the entire run.

- `bearer` and `dpop` authenticate ES256 access tokens against a preloaded
  JWKS. Each DPoP proof is signed before timing and spent once. `signature`
  measures just verification of the same signing input with an imported key.
- `code`, `refresh` and `credentials` submit Basic-authenticated token requests
  to in-memory services with opaque token issuance. Seeding single-use codes
  and refresh tokens and constructing requests happen outside timing.
- `cookie` opens and updates an encrypted session. `missing`, `broken` and
  `expired` check the expected refusal, including a signed expired JWT.
- `password` hashes at the production PBKDF2 cost. `load` measures the median
  of seven fresh interpreter imports per round, excluding interpreter launch.
- `memory` traces incremental live and peak Python bytes after warmup,
  collecting every 10,000 bearer checks up to 100,000. This excludes native
  allocations. The final snapshot lists the top retained allocations.
