# Publishing @udibo/oauth2

The package is published to both [npm](https://www.npmjs.com/package/@udibo/oauth2)
and [JSR](https://jsr.io/@udibo/oauth2) from the same semantic-release run. npm
gets the `tsc` build in `dist/`; JSR gets the TypeScript sources in `src/` as
`jsr.json` lists them. The first release was **0.1.0**, and the first release
from the Node toolchain is **0.15.0** (`0.14.1` is the last Deno-built tag).

Every push to `main` whose [Conventional Commits](https://www.conventionalcommits.org)
call for a release publishes one, as long as the repository variable
`OAUTH2_RELEASE_ENABLED` is `true`. Setting it to anything else is the off
switch. Nothing in the validation commands below publishes a package.

## Release configuration in place

The release job depends on these:

1. The `oauth2` package in JSR's `@udibo` scope, linked to `udibo/oauth2` in the
   package settings. The release job uses GitHub OIDC; no JSR token is stored.
   See [JSR publishing](https://jsr.io/docs/publishing-packages).
1. The `@udibo/oauth2` package on npm, with this repository configured as its
   trusted publisher (see **npm trusted publishing** below). No npm token is
   stored.
1. The `release` GitHub environment, with its deployment branches limited to
   `main`. The release job names it, so GitHub starts the job only for a run on
   `main` and hands it the environment's secrets there. A workflow edited on any
   other branch cannot read those secrets, and the npm trusted publisher accepts
   only an OIDC token minted in that environment. Keep the release secrets there, not at
   the repository level, where every workflow on every branch can read them.
1. The `DEPLOY_KEY` semantic-release pushes the release commit and tag with,
   stored as a secret of the `release` environment. The Go and Rust release
   jobs push their changelog commits with the same key. GitHub does not issue one:
   a deploy key is an SSH keypair you generate, whose public half is registered
   on the repository and whose private half becomes the secret. To replace it,
   generate a new pair, register it, and store it in the environment:

   ```sh
   ssh-keygen -t ed25519 -N "" -C "semantic-release@udibo/oauth2" -f ./deploy_key
   gh repo deploy-key add ./deploy_key.pub --repo udibo/oauth2 \
     --title "semantic-release $(date +%F)" --allow-write
   gh secret set DEPLOY_KEY --repo udibo/oauth2 --env release < ./deploy_key
   shred -u ./deploy_key ./deploy_key.pub
   ```

   Leave the passphrase empty: `actions/checkout` cannot unlock an encrypted
   key. Delete the local copies afterwards — the private half lives in the
   environment secret, and replacing a lost key means generating a new pair.
   A key that `gh` adds is tied to the `gh` login and is removed if that
   authorization is revoked; to avoid that, add the public half under
   **Settings → Deploy keys** instead.

   Then delete the previous key. Overwriting the secret does not revoke it: the
   old key keeps write access and the ruleset bypass below until it is gone from
   the repository's deploy keys. Check that no release job is running
   (`gh run list --repo udibo/oauth2 --branch main --status in_progress`), so
   none is between pushing its release commit and its tag, then find the old
   key's ID by its title and delete it:

   ```sh
   gh repo deploy-key list --repo udibo/oauth2
   gh repo deploy-key delete OLD_KEY_ID --repo udibo/oauth2
   ```

   The release job's **Clone repository** step clones over SSH with the
   secret, so a secret that matches no registered key fails there, before
   semantic-release runs. To confirm the rotation, re-run the latest release
   job on `main` and check that **Clone repository** succeeds and logs
   `Temporarily overriding GIT_SSH_COMMAND`; without that line the secret is
   empty and the clone fell back to `GITHUB_TOKEN`. The re-run publishes
   nothing when no releasable commit is pending.

   The key is what lets the release push to a protected branch. `main`'s ruleset
   requires a pull request and lists `DeployKey` as an always-bypass actor, so
   semantic-release pushes as that identity while ordinary changes stay behind
   pull requests. Without the bypass the release cannot push at all; with a
   ruleset that requires no pull request, `GITHUB_TOKEN` would do and the key
   would be redundant.
1. The repository variable `OAUTH2_RELEASE_ENABLED=true`.
1. Optional: a `CODECOV_TOKEN` repository secret. The coverage upload from the
   Node 24 job does not fail the build without it, but a token keeps uploads
   from pull requests reliable.

The `0.0.0` tag on the initial package import is a version baseline, not a
published package. `scripts/verify-release.ts` rejects commits since
semantic-release's last release head that change a published file and reference
the private application repository — by URL, by `owner/repo` name, or by the
`repo#<n>` shorthand that release notes would link to it — before notes are
generated, release files are prepared, or packages are published. Only those
commits reach the release notes (`scripts/release-commits.ts`), so a commit
that changes only another language, tooling or CI does not block a release.
With no previous release, it checks all such commits. Pull-request CI applies
the check to every commit since the base head, whatever it changes, and to the
proposed squash title and body, including edits to that text. Keep commit footers and URLs
public; these guards do not remove references from Git history or rewrite
published release notes. The workflow prints a semantic-release dry run before
the real run.

## Validate a release

From this directory, with Node.js 22.18 or later and pnpm:

```sh
pnpm install --frozen-lockfile
pnpm check
pnpm test:coverage
pnpm test:browser
pnpm build
pnpm smoke
pnpm jsr:dry-run
```

`pnpm check` runs the type-aware lint, formatting check, and `tsc`, then the
documentation gates: `doc:lint` (JSDoc on every exported symbol and public
member), `doc:check` (type-checks the fenced snippets in the Markdown and every
JSDoc `@example`), `doc:links` (local links and headings), and `llms:check`
(`llms-full.txt` matches `llms.txt`; regenerate with `pnpm llms:generate`).
`pnpm smoke` packs the package, installs the tarball into an empty project, type
checks a consumer of every subpath under NodeNext resolution, runs the
`udibo-oauth2` command from the installed package, and imports each subpath on
Node. It needs npm 11.6.0 or later, because earlier npm can crash resolving the
consumer's Vitest pin (see
[Known Limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#typescript-runtime)). `--install-only` skips
the pins, the type check and the imports, so it runs on any npm: the Node 22 job
uses it to install the tarball with Node 22's bundled npm 10, then upgrades npm
for the full run.

The workflow in [`.github/workflows/ci-cd.yml`](../.github/workflows/ci-cd.yml)
runs `pnpm check` and `pnpm test` on Node 22, 24, and 26 on Linux and on Node 26
on Windows and macOS; builds, smoke-tests, and dry-runs the JSR publish for the
package on Node 22, 24, and 26; and runs `pnpm test:browser` in headless
Chromium, installed with `playwright install --with-deps chromium`, so a missing
browser fails instead of skipping the suite. The release job requires every one
of those jobs to succeed; a failed or skipped prerequisite prevents publication.
A pull request that changes nothing under `typescript/`, `spec/`,
`conformance/` or `.github/` skips these jobs.

## Release configuration

`.releaserc.json` runs, in order: `scripts/release-commits.ts`, which drops every
commit that changes no file the npm or JSR package publishes (the non-test
files in `src/`, the guides in `docs/`, the README and other published files,
the package skill, `package.json`, `jsr.json` and the two `tsconfig` files that
shape the build), so a `feat:` that touches only Rust, the spec, the
conformance suite or harness, tests, examples, templates, scripts or CI never
releases this package, and hands the rest to the commit
analyzer and release-notes generator (the `conventionalcommits` preset, so `feat!:` and `fix(scope)!:` are
read as breaking), `@semantic-release/changelog` for `CHANGELOG.md`, the
`verifyReleaseCmd` guard above, `@sebbo2002/semantic-release-jsr` (rewrites
`jsr.json` and publishes to JSR over OIDC), `@semantic-release/npm` (rewrites
`package.json` and publishes this `typescript/` directory to npm over OIDC, with a
provenance attestation), `@semantic-release/github`, and `@semantic-release/git`,
which commits `CHANGELOG.md`, `package.json`, and `jsr.json`. `semantic-release`,
each plugin, and the `conventional-changelog-conventionalcommits` preset are
exact-pinned devDependencies, so the release job runs the versions in the
lockfile. The preset stays on 9.x: 10.x needs `conventional-changelog-writer` 9,
and the commit analyzer and notes generator bundled with semantic-release 25
load writer 8.

`pnpm build` runs before semantic-release because `@semantic-release/npm`
verifies registry authentication during `verifyConditions`, which needs `dist/`
to exist. That makes a credential problem fail before a release commit or tag
exists.

## npm trusted publishing

**In effect since 0.2.0.** 0.1.0 predates it and carries no provenance
attestation: npm cannot configure a trusted publisher for a package that does
not exist yet. This repository stores no npm credential: the release job mints
an OIDC token, `@semantic-release/npm` exchanges it with the registry for
publish rights, and npm attaches a provenance attestation automatically.

The trust relationship is configured on npmjs.com, under the package's **Trusted
Publisher** settings: organization `udibo`, repository `oauth2`, workflow
filename `ci-cd.yml`, environment `release`. The workflow file and the
environment keep those names for this reason; renaming either means updating
the trusted publisher to match, or the exchange stops matching.

Three things follow from that, all enforced by `scripts/release-config.test.ts`:

- The release job runs in the `release` environment, and no other job in any
  workflow does.
- The job needs `id-token: write`. Without it the runner cannot mint the token
  and the publish has nothing to fall back on.
- No `NPM_TOKEN` belongs in the workflow. A stored credential would silently
  take precedence over the OIDC exchange, reintroducing the long-lived publish
  secret it exists to remove. The release job also takes no dependency cache
  and does not set `registry-url` on `actions/setup-node`, which would write an
  `.npmrc` with a placeholder token.

OIDC publishing needs npm 11.5.1 or later, so the release job installs an
exact npm before it runs: the version the package job's Node 22 smoke uses,
never `latest`. Bump both together.

## What the release does

- Checks the unreleased commit references and the dependency rules above.
- Generates `CHANGELOG.md` and stamps `package.json` and `jsr.json` with the
  release version.
- Publishes the TypeScript sources to JSR and `dist/` to npm.
- Commits the release files, pushes the commit and tag with the deploy key, and
  creates a GitHub release.

A release is not a transaction across Git, JSR and npm. If publication fails
after the release commit or tag was pushed, inspect all three before retrying.
If the version already exists on JSR, do not try to overwrite it — JSR versions
are immutable, and so are npm versions in practice. If only Git advanced, or if
JSR published and npm did not, resolve that partial release state deliberately
before rerunning.

The main release rules map a breaking header or footer on a shipped change
to a major version. Keep the previous minor rule on the 0.x maintenance line.
See [the stability policy](docs/stability.md).

## Verify the published version

In a fresh directory outside this repository:

```sh
npm init -y
npm install @udibo/oauth2@<version>
npx udibo-oauth2 --help
```

Import a few subpaths from a Node ESM script and from a TypeScript file checked
under `moduleResolution: NodeNext`; `pnpm smoke` does the same for every
subpath against the local tarball. Then confirm on npm that the version shows a
provenance badge and that the package file listing holds `dist/`, `README.md`,
`LICENSE`, and `SECURITY.md` but no test source.

For JSR, run `npx jsr add @udibo/oauth2@<version>`, check every subpath type
checks, and inspect the JSR page's README, license, and file listing, again
confirming that test source is absent. JSR's
[package rules](https://jsr.io/docs/publishing-packages#jsr-package-rules) and
[immutable-version policy](https://jsr.io/docs/immutability) apply to the
uploaded artifact. The local dry run verifies packaging, not account settings,
repository permissions, or the eventual registry upload. It also cannot show how
JSR renders the README's relative links.

Before 1.0, a release that fixes a security issue is announced in its release
notes alone, since the package has no known users yet. From 1.0 on, announce it
once the version is confirmed on npm and JSR: publish a GitHub security advisory
for the repository, or deprecate the affected versions with
`npm deprecate "@udibo/oauth2@<affected range>" "<message naming the fixed version>"`.
Downstream projects and templates often pin a release a few days old on purpose,
behind release-age gates. A fix that appears only in the changelog has no advisory
and no deprecation, so nothing tells those pins to move.

## The command name on npm

The package's `bin` is `udibo-oauth2`. No npm package has that bare name, so
`npx udibo-oauth2` run where `@udibo/oauth2` is not installed offers to download
whatever package someone later registers under it. The guides tell readers to
install `@udibo/oauth2` first or to use
`npx --package @udibo/oauth2 udibo-oauth2`. Registering the unscoped name for
Udibo, or deprecating a placeholder package that points at `@udibo/oauth2`,
closes that gap.
