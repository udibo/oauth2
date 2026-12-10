# Releasing the Python packages

Nothing here runs without the owner. No one publishes to PyPI, reserves a
name or pushes a `python/v*` tag until the owner asks for it. Both release
workflows stay off until the repository variable `PYTHON_RELEASE_ENABLED` is
`"true"`.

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
3. In each GitHub repository, create the `pypi` environment. Add yourself as
   a required reviewer if you want to approve each publish.
4. Set the repository variable `PYTHON_RELEASE_ENABLED` to `true` in
   `udibo/http-error`, then ask for the release.

## Release steps (after the owner asks)

1. **udibo-http-error.** Confirm `python/pyproject.toml` says `0.1.0`, then
   tag `main` with `python/v0.1.0` in `udibo/http-error`. The workflow tests,
   builds, checks the tag against the version, and publishes with
   attestations. Check https://pypi.org/project/udibo-http-error/.
2. **Switch oauth2 to the published package.** In a PR, remove
   `[tool.uv.sources]` from `python/pyproject.toml` and run `uv lock`. The
   lock only resolves once the release is more than 3 days old, because of
   `exclude-newer = "3 days"`. Never lower that setting. In the same PR,
   delete the lines of `scripts/check-consumer.sh` that read
   `[tool.uv.sources]` and install `$http_error` (the script fails once the
   source is gone), and the `grep -v '^udibo-http-error @ git'` filter in the
   `python.yml` audit step. Merge once CI is green.
3. **udibo-oauth2.** Set `PYTHON_RELEASE_ENABLED` to `true` in `udibo/oauth2`,
   confirm the version in `python/pyproject.toml`, replace `(unreleased)` in
   `python/CHANGELOG.md` with the release date, and tag `main` with
   `python/v0.1.0`. Check
   https://pypi.org/project/udibo-oauth2/.
4. In a fresh virtual environment, run `pip install "udibo-oauth2[fastapi]"`,
   start `udibo-oauth2 idp dev`, and fetch its
   `/.well-known/openid-configuration` through a `DirectClient`.

Later releases bump the version in `pyproject.toml` and in the agent skill
(`skills/udibo-oauth2-python/SKILL.md`), and add a dated `CHANGELOG.md`
section, in the same PR, then tag. A `feat(python)` or `fix(python)` commit never
releases the TypeScript package.
