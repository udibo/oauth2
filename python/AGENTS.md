# Python agent instructions

This directory is the Python port of `@udibo/oauth2`: the distribution
`udibo-oauth2`, imported as `udibo.oauth2`. It keeps the TypeScript package's
protocol behavior and concept names with an idiomatic Python API. Read
[`PORTING.md`](PORTING.md) before changing public API; the root
[`PORTING.md`](../PORTING.md) is the cross-language standard.

Run every command from `python/` with [uv](https://docs.astral.sh/uv/) 0.13 or later:

```sh
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run mypy src tests conformance examples && uv run pyright
uv run pytest --cov --contract-coverage
uv run coverage json -o coverage.json && uv run python scripts/coverage_floors.py coverage.json
uv run python scripts/doc_check.py && uv run python scripts/doc_lint.py
uv run --group docs python -m sphinx -W -q -b html reference reference/_build/html   # API reference (Read the Docs)
node scripts/export-map.ts --check   # regenerate without --check
bash scripts/check-consumer.sh
```

## Rules

- `coverage-floors.json` holds a floor per package, one for the total and one (`file`) every source file must reach; raise a floor when coverage rises, never lower one to pass.
- Every field of an exported class carries an attribute docstring (or an `Attributes:` entry); `scripts/doc_lint.py` and `tests/test_doc_lint.py` refuse one without.
- `skills/udibo-oauth2-python/SKILL.md` is the agent skill. Its `version`, `targets` and install pin move with `pyproject.toml`'s version (`tests/test_docs.py` checks them and its links).
- `exclude-newer = "3 days"` is the release-age rule every language follows. Never lower it. The one standing exemption, which the owner approved, is `udibo-http-error` (same owner); exempt another package only as the root `AGENTS.md` allows.
- Every file in `../conformance/vectors/` and `../spec/` is replayed by a test or listed as pending in `VECTORS.md`; remove a file from the pending list in the same change that replays it.
- `../spec/`, `../conformance/` and the root `PORTING.md` belong to every language: a change there is its own pull request and keeps TypeScript, Rust and Go passing.
- Commits use Conventional Commits. A Python-only change touches no file the TypeScript package publishes; use `chore`, `test`, `ci` or `docs` for anything that would otherwise release TypeScript.
- Releases are automatic: `scripts/release.py` picks the version from Conventional Commits on `main` that change a shipped file, and the release workflow commits, tags and publishes it. Never publish to PyPI or push a `python/v*` tag by hand without an explicit request from the owner; the workflow stays off behind `PYTHON_RELEASE_ENABLED`.
  [`RELEASING.md`](RELEASING.md) lists what the owner sets up and the release steps; record each change in [`CHANGELOG.md`](CHANGELOG.md).
- This is an authentication library: fail closed, port the negative tests with the positive ones, and never weaken a check to make a case pass.
- Docs and examples must not explain how to run this package as a multi-tenant identity service.
