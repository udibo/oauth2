#!/usr/bin/env bash
# Build the wheel and sdist, install each into a fresh virtual environment
# outside the repository, and import the package the way a consumer would.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist
uv build --no-sources
# Until udibo-http-error is on PyPI, install the revision pyproject.toml pins.
http_error="$(python3 -I -c 'import tomllib; s = tomllib.load(open("pyproject.toml", "rb"))["tool"]["uv"]["sources"]["udibo-http-error"]; print(f"udibo-http-error @ git+{s["git"]}@{s["rev"]}#subdirectory={s["subdirectory"]}")')"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for artifact in dist/*.whl dist/*.tar.gz; do
  uv venv --quiet "$work/venv"
  uv pip install --quiet --python "$work/venv" "$http_error"
  uv pip install --quiet --python "$work/venv" "$artifact"
  (
    cd "$work"
    venv/bin/python -I - <<'PY'
import importlib.metadata
from pathlib import Path

from udibo import oauth2

package = Path(oauth2.__file__).parent
assert (package / "py.typed").is_file(), "py.typed is missing"
assert not (package.parent / "__init__.py").exists(), "udibo must stay a namespace package"
assert importlib.metadata.version("udibo-oauth2")
import udibo.http_error  # the namespace is shared
PY
  )
  rm -rf "$work/venv"
  echo "ok: $artifact"
done
