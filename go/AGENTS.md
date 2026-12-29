# Go agent instructions

This directory is the Go port of `@udibo/oauth2`, the module `github.com/udibo/oauth2/go`. The repository root's `AGENTS.md` covers the layout. It keeps the TypeScript package's protocol behavior and concept names with an idiomatic Go API. Run every command from `go/` with Go 1.26 or later.

| Package | Holds |
| --- | --- |
| `oauth2` (root) | Models, resource server, authorization server and grants, direct client, `Secret` |
| `bff` | Browser sign-in, sessions, local resource protection and proxying |
| `identity`, `identity/passkey` | Password, one-time codes, MFA, external providers, WebAuthn |
| `oauthtest`, `oauthtest/tenant` | Test issuer, manual clock, fixtures and the fake Udibo tenant |
| `contracttest` | Shared store contracts, each case tagged `[contract:<id>]` |
| `docs` | Guides; their code blocks are the tested examples (`docs/docs_test.go`) |
| `examples` | Three runnable programs, each with a README and tests |
| `skills/udibo-oauth2-go` | The agent skill; the release job moves its version and pins |
| `cmd/conformance-server`, `cmd/udibo-oauth2` | Conformance harness and the CLI |
| `internal/secretflow` | Static check that no `Secret` reaches an interface conversion outside print paths |
| `internal/publicsuffix` | The bundled Public Suffix List, copied from the TypeScript snapshot by `scripts/public-suffix.ts` |
| `internal/doccheck` | Fails when an exported identifier in a public package has no doc comment |

Read [`PORTING.md`](PORTING.md) before changing public API. [`EXPORTS.md`](EXPORTS.md) maps each TypeScript export to Go; regenerate it with `node scripts/export-map.ts`.

## Gates

CI (`.github/workflows/go.yml`) runs these; run the ones your change reaches before pushing:

- `gofmt -l .` prints nothing, `go vet ./...` passes, and no executable is committed (build into `bin/` or `/tmp`).
- `go test -race -json ./... | go run ./internal/contractcoverage`: every shared contract passes, with 0 untested.
- `go run ./internal/coveragefloor <unit profile> <interop profile>` on profiles from `go test -coverpkg=<the public packages, as in go.yml> -coverprofile=<profile> ./...` and the same with `-tags=interop ./interop`: statement coverage per public package and in total, unit tests and shared suites merged, stays at or above `coverage-floors.json`. A test that only repeats a shared scenario can go, since the scenario keeps its lines covered. Raise a floor when your tests raise a package; never lower one to merge.
- `go test -tags=interop ./interop` after `pnpm --filter @udibo/oauth2 install` in `typescript/` and `pnpm install` in `conformance/runner/`: the shared scenario, client, BFF and tenant suites.
- `node scripts/export-map.ts --check` and `node scripts/public-suffix.ts --check`.
- `go run ./internal/doccheck`: every exported identifier in a public package has a doc comment.
- `scripts/fuzz.sh 10`: every fuzz target. CI gives each 10 seconds on a pull request, 30 on `main` and 10 minutes a night (`go-fuzz-nightly.yml`).
- Before a behavior change merges, run the differential runner against the TypeScript harness (`conformance/README.md`, "Diff two servers", with `--right-name go`) and turn each difference into a scenario and a fix.

## Rules

- Tokens, codes and secrets are `oauth2.Secret`. Wrap library-generated values with the unexported `secret()`, never `MustSecret` on remote, store or request input; stores persist `Stored` forms.
- A guide's Go code block is marked `<!-- example: <file>/<Decl> -->` and must equal that declaration's source; edit the example, then copy it.
- Releases are tagged automatically from Conventional Commits when the module changes, and the release job adds each one to `CHANGELOG.md`; never tag or edit the changelog by hand. Test, CI and docs-only commits use `test:`, `ci:` or `docs:` so they release nothing.
- Docs and examples must not explain how to build multi-tenant identity-as-a-service on this module.
