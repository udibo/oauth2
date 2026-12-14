# C# implementation

Read the repository instructions, ../PORTING.md and PORTING.md. Run from csharp/
with .NET SDK 10.0.405 and Node 26. Run `pnpm install --frozen-lockfile`
in both `../conformance/runner` and `../typescript` for the shared suites.
Run `bash scripts/http-error.sh` before
`dotnet restore --locked-mode` to prepare the temporary pinned feed.
Run `dotnet format --verify-no-changes --no-restore`,
`dotnet test --no-restore -c Release --coverage --coverage-output-format cobertura`,
`node scripts/export-map.ts --check` and `bash scripts/check-consumer.sh`.
Keep the public API files and XML docs current. Every shared behavior goes
through a shared suite. A release needs the owner's switch and a published
HTTP error package. Never set the switch or publish manually.

Run `bash scripts/fuzz.sh 5` on Linux x64 for a short SharpFuzz run seeded
from the shared vectors. Add each new parser to the target list and seed
selection in that script and to fuzz/Program.cs.

Run the test project with --report-ctrf --report-ctrf-filename contracts.json
and run python3 scripts/contract-coverage.py --language csharp
tests/bin/Release/net10.0/TestResults/contracts.json. The inventory test
compares IDs and rules with the shared YAML and pending ledger.
Each named skip requires a matching reason and passing counterparts in
the same fixture. Every other case must pass.

Set UDIBO_REPLAY_REPORT to a fresh absolute file path before running tests.
Load vectors and specs through Replay.Load. Run
`python3 scripts/inventory.py --evidence "$UDIBO_REPLAY_REPORT" --report tests/bin/Release/net10.0/TestResults/contracts.json`
to check each replay against the successful test run and the SHA-256 digest of
the corresponding shared file.

The clean consumer compiles every public type's XML example and executes
the entry point examples marked with `<code run="true">`. Include an
example when adding a type. Add runnable guide snippets in C# fences.
Run `python3 scripts/release-test.py` for the guide links and skill pin.
Run `bash scripts/client-interop.sh /tmp/csharp-client`,
`bash scripts/server-interop.sh /tmp/csharp-server` and
`bash scripts/differential.sh /tmp/csharp-differential` for wire changes.
