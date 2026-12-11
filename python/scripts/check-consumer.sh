#!/usr/bin/env bash
# Build the wheel and sdist, install each into a fresh virtual environment
# outside the repository, and import the package the way a consumer would.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist
uv build --no-sources
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for artifact in dist/*.whl dist/*.tar.gz; do
  uv venv --quiet "$work/venv"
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

# Every module that needs no extra imports from a bare install.
import importlib
import pkgutil

EXTRAS = {
    "udibo.oauth2.fastapi": "fastapi",
    "udibo.oauth2.django": "django",
    "udibo.oauth2.flask": "flask",
    "udibo.oauth2.testing.contract": "testing",
}
for module in pkgutil.walk_packages(oauth2.__path__, "udibo.oauth2."):
    name = module.name
    if name.endswith(".__main__"):  # runs the CLI
        continue
    if any(name == extra or name.startswith(f"{extra}.") for extra in EXTRAS):
        continue
    importlib.import_module(name)

# A module behind an extra says which extra to install.
for name, extra in EXTRAS.items():
    try:
        importlib.import_module(name)
    except ImportError as error:
        assert f"udibo-oauth2[{extra}]" in str(error), f"{name}: {error}"
    else:
        raise AssertionError(f"{name} imported without the {extra} extra")
PY
  )
  rm -rf "$work/venv"
  echo "ok: $artifact"
done
