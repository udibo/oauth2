# OpenID Foundation Conformance

This directory runs the
[OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)
against `idp dev`, the package's development identity provider. The suite was
written by the OpenID Foundation, not by this package's authors, so a
conformance test is a check that does not share their reading of the
specifications. It is not an OpenID certification. Certification is a separate
submission to the Foundation, and this package has not been submitted.

| File                    | What it is                                                                                    |
| ----------------------- | --------------------------------------------------------------------------------------------- |
| `run.sh`                | Starts the stack, runs both plans for one profile, and fails on any result the expected files don't list |
| `compose.yml`           | The suite, its database and proxy, and `idp dev` behind TLS on a private network              |
| `idp.json`              | The provider's issuer, seeded user and the two clients registered for the suite               |
| `suite-config.json`     | The suite's test configuration and the browser script that signs the user in                  |
| `expected-failures.json`| Every failure and warning the `default` profile produced, with the reason for each             |
| `expected-failures-pkce-optional.json` | The same for the `pkce-optional` profile                                       |
| `expected-skips.json`   | Modules allowed to skip, with the reason for each                                             |
| `requirements.txt`      | The suite runner's Python dependencies, pinned by hash                                        |

## What runs

- **Suite:** release v5.3.5 (commit `246b2c14b8562012b02d0ac462d667fe49e1a937`),
  with its server and proxy images pinned by digest in `compose.yml`.
- **Plans:** `oidcc-config-certification-test-plan` and
  `oidcc-basic-certification-test-plan` with
  `server_metadata=discovery` and `client_registration=static_client`. The
  Basic plan runs with the `code` response type, with `client_secret_basic`
  and, for one module, `client_secret_post`.
  The `pkce-optional` profile also runs
  `oidcc-rp-initiated-logout-certification-test-plan` with the `code`
  response type, since its sign-in sends no PKCE challenge either. Both
  clients register the suite's `post_logout_redirect` URL, and their secrets
  are at least 32 bytes because one logout module signs an ID token hint with
  HS256 under the client secret.
- **Provider:** `idp dev`, in TypeScript, Rust, Go, Java, Python, PHP, C# and Ruby. Each provider uses the shared expected
  files for its profiles. The compiled Rust and Go providers run in a Debian container, the
  Java one in an Eclipse Temurin 21 JRE container, and the Python one in a Python 3.13 slim
  container. PHP uses the PHP 8.4 CLI container. C# runs in the ASP.NET Core 10 runtime image. Ruby uses a pinned Ruby 3.4 container and installs the built gems offline. All run with `state` required
  and consent granted automatically. It holds an ES256 and an RS256 signing
  key. Two confidential clients are registered by hand, since the provider has
  no dynamic client registration: `conformance-client` gets RS256 ID tokens
  and `conformance-client-2` gets ES256 ones. The Dynamic plan is not run.
- **Profiles:** `default` runs `idp.json` as written, with PKCE required.
  `pkce-optional` runs the same file with `"requirePKCE": false`. The Basic
  plan's code flow sends no PKCE challenge, so only the second profile tests
  the flows behind the first authorization request. Each profile has its own
  expected-failures file. Even with the override, the confidential client
  must supply a nonce when omitting the challenge. Public clients always
  need PKCE for the code grant.
- **Network:** the suite reaches the provider as `https://idp`, through an
  nginx proxy with a throwaway self-signed certificate, because the suite
  requires HTTPS endpoints. Nothing is published beyond the runner's loopback.

`.github/workflows/oidc-conformance.yml` runs both profiles for TypeScript, Rust, Go, Java, Python, PHP,
Ruby and C# every Tuesday and on demand. It uploads each run's exported logs as the
`oidc-conformance-results-<language>-<profile>` artifact, kept for 90 days, and opens or updates an issue titled
"OIDC conformance run failed" when a run fails on `main`.

## Run it locally

You need Docker with Compose, `python3`, `openssl` and `git`.

```sh
(cd typescript && pnpm build)
conformance/oidf/run.sh /tmp/oauth2-conformance default
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional

(cd rust && cargo build --release -p udibo-oauth2-cli)
conformance/oidf/run.sh /tmp/oauth2-conformance default rust
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional rust

(cd go && go build -mod=readonly -o bin/udibo-oauth2 ./cmd/udibo-oauth2)
conformance/oidf/run.sh /tmp/oauth2-conformance default go

(cd java && ./gradlew :cli:installDist)
conformance/oidf/run.sh /tmp/oauth2-conformance default java
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional java

(cd csharp && bash scripts/http-error.sh && dotnet restore --locked-mode && dotnet publish src/Udibo.OAuth2.Cli -c Release --no-restore)
conformance/oidf/run.sh /tmp/oauth2-conformance default csharp
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional csharp

conformance/oidf/run.sh /tmp/oauth2-conformance default ruby
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional ruby

conformance/oidf/run.sh /tmp/oauth2-conformance default python
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional python
# With http-error checked out beside oauth2:
(cd php && composer install)
conformance/oidf/run.sh /tmp/oauth2-conformance default php
conformance/oidf/run.sh /tmp/oauth2-conformance pkce-optional php
```

The third argument selects `typescript` (the default), `rust`, `go`, `java`, `python`, `ruby` or `php`.
For Ruby, run `bundle install` in `ruby/` first. The runner packages the built gems and locked Puma dependencies.
Set `GO_BIN_DIR` to use a different directory holding the Go binary.
`RUST_BIN_DIR` points at another directory holding the `udibo-oauth2` binary;
it must run on Debian trixie's glibc. `JAVA_CLI_DIR` points at another
`installDist` directory (it holds `bin/udibo-oauth2` and `lib/`). For `python`
the script needs `uv`: it installs the locked `python/` package and its
dependencies for Linux and Python 3.13 into `<work-dir>/python-site`.

The script exits non-zero when a result differs from the expected files,
including an expected failure that no longer happens. The suite's own
interface stays at `https://localhost.emobix.co.uk:8443` while the stack runs.
Results land in `/tmp/oauth2-conformance/results`.

## Code binding policy, 2026-12-27

The [optional profile run](https://github.com/udibo/oauth2/actions/runs/52055290692/job/160955587050)
on the code binding change produced one additional refusal. Basic module
`oidcc-ensure-request-without-nonce-succeeds-for-code-flow` uses a static,
confidential client and sends neither a PKCE challenge nor a nonce.
OpenID Connect Core permits omission of the nonce in the code flow. Our
policy requires one when a confidential client omits PKCE, so authorization
returns `invalid_request`. The exception in the results file names that
single variant and authorization response check. The shared scenario
`authorization-code.pkce-optional.missing-nonce` requires the refusal.

For this run Config passed. In Basic, 25 modules passed, four produced
warnings, four needed review, one was skipped and one failed as described
above. In RP-Initiated Logout three passed and eight required review.
The default profile retains its separate PKCE requirements. A match to
these recorded results does not establish OpenID certification.

The dated runs below describe earlier versions of the provider.

## Go, recorded on 2026-12-06

The Go default profile matched the shared expected results in [the Config and
Basic OP run](https://github.com/udibo/oauth2/actions/runs/47624927388/job/146004129213).
Discovery passed. The Basic plan completed the valid-PKCE code flow and
returned the expected refusals for flows that omitted PKCE.

## Go `pkce-optional`, recorded on 2026-12-07

The first local `pkce-optional` run against the Go `idp dev` (suite v5.3.5)
found five differences from TypeScript and Rust:

- The authorization endpoint refused `claims` and `id_token_hint` with
  `invalid_request`, where the other languages ignore parameters they do not
  use (`oidcc-claims-essential`, `oidcc-id-token-hint`).
- UserInfo did not read an RFC 6750 §2.2 body token
  (`oidcc-userinfo-post-body`).
- The provider did not default `preferred_username` to the sign-in username
  (`oidcc-scope-profile`, `oidcc-scope-all`).
- The end-session endpoint answered the browser an empty 204 rather than a
  page, so eight RP-Initiated Logout modules could not capture it.

With those fixed, Go matches both shared expected files, including the
RP-Initiated Logout plan, and no expected file changed for it.

## Rust, recorded on 2026-12-06

The Rust `idp dev` was run against both profiles with suite v5.3.5 and gave
the TypeScript results exactly: every `default` failure is one
`expected-failures.json` lists, and `pkce-optional` gave the same pass,
warning and review results as TypeScript, both before and after the
2026-12-07 consent fix. No expected file changed for it.

## Results recorded on 2026-12-03

### Config plan

`oidcc-discovery-endpoint-verification` failed one check:
`id_token_signing_alg_values_supported` lacked `RS256`, which OpenID Connect
Core §15.1 makes mandatory to implement for an OP. The provider now holds an
RS256 key next to the ES256 one and lists both, so that expected failure is
removed.

### Basic plan, `default` profile

Of 35 modules, 2 pass, 2 need review, 1 is skipped and 30 fail:

- **Pass:** `oidcc-response-type-missing` and
  `oidcc-ensure-request-with-valid-pkce-succeeds`.
- **Review:** `oidcc-ensure-registered-redirect-uri` and
  `oidcc-ensure-request-object-with-redirect-uri`. The provider shows its
  `redirect_uri not authorized` error instead of redirecting, which is the
  required behavior, and the suite asks a person to confirm the captured page.
- **Skipped:** `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`.
  The provider refuses the request object with `request_not_supported`, which
  the suite accepts as a provider that does not support request objects.
- **Fail on PKCE (30):** the Basic plan's code flow sends no
  `code_challenge`, and the provider requires PKCE, so the first authorization
  request gets `invalid_request` ("code_challenge required").
  `oidcc-prompt-none-not-logged-in` fails the same way: the missing challenge
  is refused before `prompt=none` can answer `login_required`.

The PKCE requirement is a deliberate deviation, recorded in
`docs/known-limitations.md` under _Deliberate deviations_. It was not turned
off to make the suite pass.

### Basic plan, `pkce-optional` profile

Of 35 modules, 26 pass, 4 pass with warnings, 4 need review (the two above,
plus `oidcc-prompt-login` and `oidcc-max-age-1`, which capture the second
sign-in page), 1 is skipped (the request object module above) and none fail.
Re-run on 2026-12-07 in TypeScript and Rust: `oidcc-refresh-token`, which
sends `prompt=consent`, failed until `"consent": "auto"` approved that
request too instead of refusing it with `consent_required`.

| Finding                                                                                                      | Modules                                                      | Bucket                                                |
| ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------ | ----------------------------------------------------- |
| The claims a scope grants go in the ID token as well as UserInfo, where Core §5.4 expects UserInfo alone (SHOULD) | `oidcc-scope-email`, `oidcc-alternate-happy-flow` (warnings) | `idp dev` behavior                                    |
| The `claims` request parameter is not supported, so an essential claim outside the granted scopes is not released | `oidcc-claims-essential` (warning)                           | Expected: the parameter is optional                   |
| No `acr` claim when `acr_values` is requested (SHOULD)                                                       | `oidcc-ensure-request-with-acr-values-succeeds` (warning)    | Expected: `idp dev` records no assurance level        |

No finding was a security defect.

### RP-Initiated Logout plan, `pkce-optional` profile

Added on 2026-12-07 and run in TypeScript and Rust with the same results. Of
11 modules, 3 pass (discovery, the logout redirect with and without `state`)
and 8 need review: the suite asks for a screenshot of the error or signed-out
page. The first run had 3 failures, because `idp dev` let a logout request
with no `client_id` and no verifying `id_token_hint` return to a URI any
configured client registered. That fallback was removed the same day.

## Change the expected results

A fix that makes an expected failure stop happening fails the run until its
entry is removed from `expected-failures.json`, so the file stays an accurate
record. Remove the entry and update the results above in the same change.

A change to what a conforming client sees on the wire is a breaking change
under [`docs/stability.md`](../../typescript/docs/stability.md), including a fix that makes
the provider stricter. Release it with that discipline.

To record a new deliberate deviation, run the script, copy the JSON template
that `--verbose` prints for each unexpected result into
`expected-failures.json`, and replace its `comment` with the reason.

## Upgrade the suite

Change, together: `SUITE_REVISION` in `run.sh` (the release tag's commit), the
server and nginx image tags and digests in `compose.yml`, and the release in
the test `scripts/conformance.test.ts`. Run it and update the expected files
and the results above. Read a release's notes before adopting it.

PHP uses the same expected results for both profiles as the other ports. The PHP copies in `php/` are checked against the shared files by CI. The CLI runs from a read-only mount with the Composer development dependencies installed.
