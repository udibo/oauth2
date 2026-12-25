# Agent instructions

This repository holds `@udibo/oauth2` and its ports. No language owns the root:

| Directory | Holds |
| --- | --- |
| `typescript/` | The published `@udibo/oauth2` package. Read `typescript/AGENTS.md` before working there. |
| `rust/` | The Rust port (Cargo workspace). Read `rust/AGENTS.md` before working there. |
| `go/` | The Go port (module `github.com/udibo/oauth2/go`). Read `go/AGENTS.md` before working there. |
| `python/` | The Python port (distribution `udibo-oauth2`, import `udibo.oauth2`). Read `python/AGENTS.md` before working there. |
| `java/` | The Java port (Gradle, `com.udibo:udibo-oauth2`). Read `java/AGENTS.md` before working there. |
| `ruby/` | The Ruby port (gem `udibo-oauth2`). Read `ruby/AGENTS.md` before working there. |
| `csharp/` | The C# port (NuGet `Udibo.OAuth2`). Read `csharp/AGENTS.md` before working there. |
| `php/` | The PHP port (`udibo/oauth2`). Read `php/AGENTS.md` before working there. |
| `docs/` | Operator guides every language shares: deployment, hardening, known limitations, key rotation, failure recovery. `docs/languages.json` lists every port for the documentation site; a new port adds itself there and names its guides from its `guides` list. Rust code blocks are doc-tested by `rust/crates/udibo-oauth2-docs`, TypeScript ones by `typescript/scripts/doc-check.ts`. |
| `spec/` | Language-neutral facts every implementation agrees on: error codes, endpoints, defaults, metadata. |
| `conformance/` | The protocol suite that every implementation passes; `conformance/oidf/` is the OpenID Foundation certification run. |

- Run each language's commands from its own directory. Never run `pnpm` at the
  repository root.
- A change to `spec/` or `conformance/` affects every language: CI runs all of
  them, and the change lands with each implementation updated or with an entry
  in that language's expected-failures ledger.
- Add a test only when a plausible mistake in our code would fail it and no
  other test. A port replays the `conformance/` scenarios and the vectors, so a
  unit test that repeats one costs every run and catches nothing; the same goes
  for a second adapter or store given inputs the shared contract suite already
  sends. Do not test the language, a dependency or what the type checker proves,
  retype a table from the source or `spec/` as the expected value, or check that
  something removed is still gone. Keep the refusals: a negative test for a
  security check is never the duplicate to drop unless its twin sends the same
  input to the same check.
- Put a fixture a second test file needs in that language's shared test support
  instead of pasting it, and never change a published testing package's API to
  do so.
- Each port's workflow ends in one `<Language> CI` job that the `main`
  ruleset requires. Add a new job to that job's `needs`, and never put `paths`
  on `pull_request`, since a required check that does not report blocks the
  merge (`typescript/scripts/language-gates.test.ts`).
- Behavior is the same across languages and the public API is idiomatic per
  language; concept names match, cased per language. [`PORTING.md`](PORTING.md)
  holds the conventions every language follows; read it before designing a
  public API in any language.
- Dependency versions wait three days after publication before we take them, as
  protection against a compromised release. Bypass the wait only for a trusted
  release that fixes a high or critical advisory, since users will want to
  upgrade urgently; each bypass needs the owner's approval and exempts that
  exact version.
- Ask the owner through your tool's question prompt, with options and the
  recommended one first, never only in prose, where a question is easy to miss.
- When a PR needs the owner's sign-off, do not ask for a review of the whole
  PR. Ask about each judgment call in it (a rule or behavior that could have
  changed, something dropped or moved, a choice between reasonable options) in
  its own question prompt, with enough before-and-after context to decide
  without opening the PR, then ask separately whether to merge.
- A PR's title becomes its squash commit, and its type releases every language
  whose published files the PR changes. When a language's users would see no
  difference (tests, a rename, a named constant), put that language's part in
  its own PR titled `refactor:` or `test:`. Title an update to a library only
  tests, docs or examples use `test:`, never with the `deps` scope, which
  releases.
- Follow Conventional Commits and the PR template. Squash-merge your own PR
  once every CI job is green on its head and it has no conflicts; a merge that
  changes a file the TypeScript package publishes can release it through
  semantic-release (`typescript/scripts/release-commits.ts` lists them). Do not publish by hand, enable the release
  gate, or change repository visibility without an explicit request.
