# Releasing the Python packages

The first releases of both packages were tagged by the owner. Since then
`udibo-oauth2` releases itself from `main` (see "Later releases"). No one
publishes by hand or reserves a name. Both release workflows stay off until
the repository variable `PYTHON_RELEASE_ENABLED` is `"true"`.

`udibo-oauth2` depends on `udibo-http-error>=0.1.0,<0.2`, so
`udibo-http-error` is released first.

## Readiness

These hold on `main` today and are checked by Python CI on every change. The
release workflow runs the tests again and the clean-consumer install:

- [x] Conformance: server 151/151, client 41/41, BFF 87/87, identity 345/345
      and cross 5/5. They pass on ASGI, and the server and BFF also pass
      through Django and Flask. The expected-failures ledgers are empty.
- [x] Every file in `conformance/vectors/` and `spec/` is replayed by a test
      (`VECTORS.md` has nothing pending).
- [x] Every TypeScript export has a Python row (`EXPORTS.md` has nothing
      Planned), checked by `node scripts/export-map.ts --check`.
- [x] The test suite (coverage gate 95%), strict mypy and pyright, ruff, and
      the doc check of every Python block.
- [x] The nightly differential run against TypeScript and the Hypothesis
      fuzzing of the parsers.
- [x] Security review of the port, with its findings fixed.
- [x] Coverage floors per package (`coverage-floors.json`), checked in CI and
      uploaded to Codecov under the `python` flag.
- [x] The agent skill (`skills/udibo-oauth2-python/SKILL.md`) targets this
      version, and its links resolve.
- [x] `bash scripts/check-consumer.sh` builds the wheel and sdist and imports
      each in a clean virtual environment outside the repository.
- [x] `pyproject.toml` declares Python 3.11+, MIT, `py.typed`, the `udibo`
      namespace package, the `udibo-oauth2` CLI and the pytest plugin.

## What the owner does

1. Create the PyPI account, or use an existing one, with 2FA on.
2. For each project, `udibo-http-error` and `udibo-oauth2`, add a
   [pending Trusted Publisher](https://docs.pypi.org/trusted-publishers/creating-a-project-through-oidc/):
   - owner `udibo`, repository `http-error` or `oauth2`;
   - workflow `python-release.yml`;
   - environment `pypi`.
3. In each GitHub repository, create the `pypi` environment and allow
   `python/v*` tags under its deployment branches and tags (the release runs
   from a tag, not a branch). Add yourself as a required reviewer if you want
   to approve each publish.
4. Set the repository variable `PYTHON_RELEASE_ENABLED` to `true` in
   `udibo/http-error`, then ask for the release.
5. For the API reference, import `udibo/oauth2` on
   [Read the Docs](https://app.readthedocs.org/dashboard/import/) as the
   project `udibo-oauth2` (`docs/languages.json` links
   `https://udibo-oauth2.readthedocs.io/`). It reads `.readthedocs.yaml` at the
   repository root. The repository's other tags (TypeScript's `0.x.y`) look
   like versions too, so set the default version to `latest` and add an
   automation rule that activates tags matching `^python/v\d+\.\d+\.\d+$`;
   each Python release then gets its own reference.

## First release steps (done for 0.1.0)

These describe the first releases, when pushing the tag by hand published it.
It no longer does: `udibo/http-error` tags with its `tag-release.yml` workflow,
and `udibo-oauth2` releases itself (below).

1. **udibo-http-error.** Confirm `python/pyproject.toml` says `0.1.0`, then
   tag `main` with `python/v0.1.0` in `udibo/http-error`. The workflow tests,
   builds, checks the tag against the version, and publishes with
   attestations. Check https://pypi.org/project/udibo-http-error/.
2. **Switch oauth2 to the published package.** Done for 0.1.0: `uv.lock`
   resolves `udibo-http-error` from PyPI. `exclude-newer = "3 days"` stays as
   it is; `exclude-newer-package = { udibo-http-error = false }` exempts only
   that package, which the same owner publishes, so a new release of it can
   be locked as soon as it is on PyPI. Never widen the exemption to a package
   from another publisher.
3. **udibo-oauth2.** Set `PYTHON_RELEASE_ENABLED` to `true` in `udibo/oauth2`,
   confirm the version in `python/pyproject.toml` and the date of its
   `python/CHANGELOG.md` section, and tag `main` with `python/v0.1.0`. The
   `pypi` environment must allow `python/v*` tags. Check
   https://pypi.org/project/udibo-oauth2/.
4. In a fresh virtual environment, run `pip install "udibo-oauth2[fastapi]"`,
   start `udibo-oauth2 idp dev`, and fetch its
   `/.well-known/openid-configuration` through a `DirectClient`.

## Later releases (automatic)

The owner chose automatic releases, as TypeScript, Rust and Go have. Once
Python CI passes on a push to `main`, `.github/workflows/python-release.yml`
runs `scripts/release.py`:

- Only commits since the last `python/vX.Y.Z` tag that change a file the
  distribution ships (`src/`, `pyproject.toml`, `README.md`, `LICENSE`)
  count. `feat` is a minor release; `fix`, `perf`, `revert` and
  `chore(deps)`/`build(deps)` a patch; a breaking change (`!` or
  `BREAKING CHANGE:`) a minor before 1.0 and a major after.
- It bumps `pyproject.toml`, `uv.lock` and the agent skill, adds a
  `CHANGELOG.md` section listing the commits, commits
  `chore(release): python/vX.Y.Z [skip ci]` to `main`, tags it with the
  `release` environment's deploy key and creates the GitHub release. It then
  starts the workflow on the tag, which tests, builds and publishes to PyPI
  with attestations. A pushed tag starts nothing by itself.
- To write the notes by hand, bump `pyproject.toml` and the skill and add the
  `CHANGELOG.md` section in a pull request; when it merges, that version is
  tagged and published as it is.
- A tag that never reached PyPI is published by the next run.

A `feat(python)` or `fix(python)` commit never releases the TypeScript
package.
