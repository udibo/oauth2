# Ruby development

Read the [shared rules](../PORTING.md) and [Ruby decisions](PORTING.md).
From this directory use Ruby 3.4+ and Bundler 4.1.2.

- Install with `bundle install` and keep the three-day cooldown.
- Run `bash scripts/measure.sh --cross` then `ruby scripts/coverage.rb`. The report
  combines the shared suites, Ruby unit tests, TypeScript issuer integration
  and executable guides in a fresh directory for each measurement.
- Run `bundle exec rubocop`, `bundle exec steep check`, `bundle exec ruby scripts/docs.rb`,
  `bundle exec ruby scripts/licenses.rb` and `bundle exec bundle-audit check --update`.
- Run `node scripts/export-map.ts --check` and `bundle exec ruby scripts/error_catalog.rb --check`.
  Regenerate either file by omitting the check flag.
- Run `bash scripts/consumer.sh` for an isolated install.
- Run `bash scripts/lowest.sh` for minimum third-party runtime versions and URI vectors.
- Read each shared input through SharedInputs in the test that exercises it.
  List it in [VECTORS.md](VECTORS.md). Keep secrets out of assertion messages.
- The owner controls release activation. Never publish or tag manually.

## Client conformance

Install the shared runner with `cd ../conformance/runner && pnpm install --frozen-lockfile --ignore-scripts`.
From Ruby, `bundle exec ruby -Itest test/client_suite_test.rb` runs the shared
client suite against a local Puma server. The coverage run includes this
test in-process. Run `bash scripts/client-cross.sh` after installing the
TypeScript dependencies to exercise the Ruby client against TypeScript.
Use `bundle exec ruby conformance/client.rb --port 0` for a standalone harness.

Use `bundle exec ruby -Itest test/server_suite_test.rb` for the shared
server cases and `bash scripts/server-cross.sh` for the TypeScript client
against Ruby. Run `bundle exec ruby scripts/protocol.rb --check` after
changes to defaults, metadata, errors or endpoints. Start the standalone
server harness with `bundle exec ruby conformance/server.rb --port 0`.

Run `bundle exec ruby -Itest test/bff_suite_test.rb` to replay the browser
scenarios and `bundle exec ruby -Itest test/browser_test.rb` to check cookie
interoperability and path handling. The browser harness binds to loopback
and allows only the configured runner origins.

Use `bundle exec ruby test/identity_suite_test.rb` to run the implemented
identity areas against the shared runner with Puma in the test process.
Run `bundle exec ruby test/identity_contract_test.rb` for the six identity
store contracts and `bundle exec ruby conformance/identity.rb --port 0`
for a loopback harness. This harness intentionally exposes test credentials
in the runner's outbox. Never use it with real accounts.

Run `bundle exec ruby test/passkey_test.rb` for passkey ceremony vectors,
CBOR boundaries, configuration and the challenge and credential contracts.
The shared passkey scenarios run with the other identity areas.

The identity suite includes external sign-in. Use the full runner without
filters for sign-off. Its fake providers run on loopback. Never point the
harness at a real account or use real provider keys.

Run the local provider with `bundle exec ruby udibo-oauth2/exe/udibo-oauth2 idp dev --port 0`.
Use the loopback default. The development fixtures grant consent automatically.

Install the TypeScript dependencies with `pnpm install --frozen-lockfile --ignore-scripts`
in `../typescript` before running `bundle exec rake`. Run just the hosted
service test double with `bundle exec ruby test/tenant_test.rb`. Its local
adapter supplies the fixture to the TypeScript tenant contract.

Run `bundle exec ruby examples/test.rb` for the application examples.
The consumer check repeats them using the installed gems. See
`examples/README.md` for the Chrome run.

For the format properties install Clang with its compiler runtime and
libFuzzer, then run `(cd fuzz && MAKEFLAGS="CC=clang CXX=clang++" bundle install)`.
Run `bash scripts/parser-checks.sh` for the PR budget. To reproduce a nightly
run set `SEED` to the workflow run number and `RUNS=100000`.

The client cross script also runs the five TypeScript token-reader
integration checks against the same loopback harness. It supplies the
test-only transport and issuer mapping. Run the script from ruby/ after
installing both the TypeScript package and shared runner dependencies.
