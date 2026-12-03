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
| `expected-skips.json`   | Modules allowed to skip (none)                                                                |
| `requirements.txt`      | The suite runner's Python dependencies, pinned by hash                                        |

## What runs

- **Suite:** release v5.3.5 (commit `246b2c14b8562012b02d0ac462d667fe49e1a937`),
  with its server and proxy images pinned by digest in `compose.yml`.
- **Plans:** `oidcc-config-certification-test-plan` and
  `oidcc-basic-certification-test-plan` with
  `server_metadata=discovery` and `client_registration=static_client`. The
  Basic plan runs with the `code` response type, with `client_secret_basic`
  and, for one module, `client_secret_post`.
- **Provider:** `idp dev` from this checkout's `dist/`, with `state` required
  and consent granted automatically. Two confidential clients are registered
  by hand, since the provider has no dynamic client registration. The Dynamic
  plan is not run.
- **Profiles:** `default` runs `idp.json` as written, with PKCE required.
  `pkce-optional` runs the same file with `"requirePKCE": false`. The Basic
  plan's code flow sends no PKCE challenge, so only the second profile tests
  the flows behind the first authorization request. Each profile has its own
  expected-failures file.
- **Network:** the suite reaches the provider as `https://idp`, through an
  nginx proxy with a throwaway self-signed certificate, because the suite
  requires HTTPS endpoints. Nothing is published beyond the runner's loopback.

`.github/workflows/oidc-conformance.yml` runs both profiles every Tuesday and
on demand. It uploads each profile's exported logs as the
`oidc-conformance-results-<profile>` artifact, kept for 90 days, and opens or updates an issue titled
"OIDC conformance run failed" when a run fails on `main`.

## Run it locally

You need Docker with Compose, `python3`, `openssl` and `git`.

```sh
pnpm build
conformance/run.sh /tmp/oauth2-conformance default
conformance/run.sh /tmp/oauth2-conformance pkce-optional
```

The script exits non-zero when a result differs from the expected files,
including an expected failure that no longer happens. The suite's own
interface stays at `https://localhost.emobix.co.uk:8443` while the stack runs.
Results land in `/tmp/oauth2-conformance/results`.

## Results recorded on 2026-12-03

### Config plan

`oidcc-discovery-endpoint-verification` fails one check:

- `id_token_signing_alg_values_supported` lacks `RS256`. ID tokens are signed
  with ES256 only. OpenID Connect Core §15.1 makes RS256 mandatory to
  implement for an OP, so this failure alone keeps the Config certification profile from
  passing.
- Warning: discovery has no `claims_supported`, a RECOMMENDED member.

### Basic plan, `default` profile

Of 35 modules, 2 pass, 2 need review and 31 fail:

- **Pass:** `oidcc-response-type-missing` and
  `oidcc-ensure-request-with-valid-pkce-succeeds`.
- **Review:** `oidcc-ensure-registered-redirect-uri` and
  `oidcc-ensure-request-object-with-redirect-uri`. The provider shows its
  `redirect_uri not authorized` error instead of redirecting, which is the
  required behavior, and the suite asks a person to confirm the captured page.
- **Fail on PKCE (29):** the Basic plan's code flow sends no
  `code_challenge`, and the provider requires PKCE, so the first authorization
  request gets `invalid_request` ("code_challenge required").
  `oidcc-prompt-none-not-logged-in` fails the same way: the missing challenge
  is refused before `prompt=none` can answer `login_required`.
- **Fail on a spec bug (2):** `oidcc-ensure-post-request-succeeds` and
  `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`,
  described below.

The PKCE requirement is a deliberate deviation, recorded in
`docs/known-limitations.md` under _Deliberate deviations_. It was not turned
off to make the suite pass.

### Basic plan, `pkce-optional` profile

Of 35 modules, 23 pass, 5 pass with warnings, 4 need review (the two above,
plus `oidcc-prompt-login` and `oidcc-max-age-1`, which capture the second
sign-in page) and 3 fail.

| Finding                                                                                         | Modules                                                                                                 | Bucket                                                |
| ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ----------------------------------------------------- |
| An authorization request sent as a form POST is not read (Core §3.1.2.1 requires GET and POST)  | `oidcc-ensure-post-request-succeeds`                                                                    | Spec bug, to fix                                      |
| A `request` object is ignored instead of refused with `request_not_supported` (Core §6, RFC 9101) | `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`                          | Spec bug, to fix                                      |
| `idp dev` releases every seeded claim whatever the scope, in the ID token and UserInfo          | `oidcc-server`, `oidcc-scope-email`, `oidcc-alternate-happy-flow`, `oidcc-claims-essential` (warnings)  | `idp dev` bug, to fix                                 |
| `prompt=consent` is refused with `consent_required` when consent is granted automatically       | `oidcc-refresh-token`                                                                                   | Expected: `"consent": "auto"` shows no consent page   |
| No `acr` claim when `acr_values` is requested (SHOULD)                                          | `oidcc-ensure-request-with-acr-values-succeeds` (warning)                                               | Expected: `idp dev` records no assurance level        |

No finding was a security defect.

## Change the expected results

A fix that makes an expected failure stop happening fails the run until its
entry is removed from `expected-failures.json`, so the file stays an accurate
record. Remove the entry and update the results above in the same change.

A change to what a conforming client sees on the wire is a breaking change
under [`docs/stability.md`](../docs/stability.md), including a fix that makes
the provider stricter. Release it with that discipline.

To record a new deliberate deviation, run the script, copy the JSON template
that `--verbose` prints for each unexpected result into
`expected-failures.json`, and replace its `comment` with the reason.

## Upgrade the suite

Change, together: `SUITE_REVISION` in `run.sh` (the release tag's commit), the
server and nginx image tags and digests in `compose.yml`, and the release in
the test `scripts/conformance.test.ts`. Run it and update the expected files
and the results above. Read a release's notes before adopting it.
