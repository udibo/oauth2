"""Sphinx configuration for the udibo-oauth2 API reference (Read the Docs).

The pages under ``api/`` are generated here on every build, one per public
namespace: a module that a parent package re-exports in full is left to that
package, and an object two namespaces export is described once, under the
first, and linked from the other.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
import sys
import tomllib
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_PYTHON = _HERE.parent
sys.path.insert(0, str(_PYTHON / "scripts"))

import doc_lint  # noqa: E402 - needs the scripts path

_PYPROJECT = tomllib.loads((_PYTHON / "pyproject.toml").read_text("utf-8"))

project = "udibo-oauth2"
author = "Udibo"
copyright = "Udibo"  # noqa: A001 - Sphinx reads this name
release = _PYPROJECT["project"]["version"]
version = release

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.intersphinx",
    "sphinx.ext.viewcode",
]

autodoc_default_options = {"show-inheritance": True, "member-order": "bysource"}
autodoc_typehints = "description"
autodoc_class_signature = "separated"
napoleon_google_docstring = True
napoleon_numpy_docstring = False
# An Attributes: section becomes a field list, so a field that also has its own
# docstring is not described twice.
napoleon_use_ivar = True
intersphinx_mapping = {"python": ("https://docs.python.org/3", None)}

html_theme = "furo"
html_title = f"udibo-oauth2 {release}"
exclude_patterns = ["_build"]


def _exports(name: str) -> dict[str, object]:
    module = importlib.import_module(name)
    return {export: getattr(module, export) for export in getattr(module, "__all__", ())}


def namespaces() -> list[str]:
    """The public modules a reader imports from, shallowest first."""
    modules = list(doc_lint.public_modules())
    exports = {name: _exports(name) for name in modules}

    def covered(name: str) -> bool:
        parts = name.split(".")
        for end in range(len(parts) - 1, 1, -1):
            parent = exports.get(".".join(parts[:end]))
            if parent is not None and all(
                export in parent and parent[export] is value
                for export, value in exports[name].items()
            ):
                return True
        return False

    return [name for name in modules if not covered(name)]


def _attribute_docs() -> dict[tuple[str, int], list[str]]:
    """Every module-level attribute docstring of the package, by name and value."""
    from sphinx.pycode import ModuleAnalyzer  # noqa: PLC0415 - Sphinx is loaded here

    package = importlib.import_module("udibo.oauth2")
    found: dict[tuple[str, int], list[str]] = {}
    for info in pkgutil.walk_packages(package.__path__, "udibo.oauth2."):
        if info.name in doc_lint.SKIPPED_MODULES:
            continue
        module = importlib.import_module(info.name)
        for (scope, name), doc in ModuleAnalyzer.for_module(info.name).find_attr_docs().items():
            if scope == "" and hasattr(module, name):
                found.setdefault((name, id(getattr(module, name))), list(doc))
    return found


def _is_callable_api(value: object) -> bool:
    return inspect.isfunction(value) or inspect.iscoroutinefunction(value)


def _data(
    target: str, export: str, value: object, docs: dict[tuple[str, int], list[str]]
) -> list[str]:
    shown = repr(value)
    lines = [f".. py:data:: {target}"]
    if len(shown) <= 80 and "\n" not in shown:
        lines += [f"   :value: {shown}"]
    lines += [""]
    lines += [f"   {line}" if line else "" for line in docs.get((export, id(value)), [])]
    return lines


def _shared(value: object) -> bool:
    return not isinstance(value, str | int | float | bool | bytes | type(None) | tuple | frozenset)


def write_pages() -> list[str]:
    """Write one page per namespace under ``api/`` and answer their names."""
    pages = _HERE / "api"
    pages.mkdir(exist_ok=True)
    for stale in pages.glob("*.rst"):
        stale.unlink()
    first: dict[int, str] = {}
    docs = _attribute_docs()
    names = namespaces()
    for name in names:
        lines = [name, "=" * len(name), "", f".. automodule:: {name}", ""]
        for export, value in _exports(name).items():
            home = first.get(id(value)) if _shared(value) else None
            if home is not None:
                role = "class" if inspect.isclass(value) else "obj"
                lines += [f"``{export}``: see :py:{role}:`{home}`.", ""]
                continue
            if _shared(value):
                first[id(value)] = f"{name}.{export}"
            target = f"{name}.{export}"
            if inspect.isclass(value):
                lines += [f".. autoclass:: {target}", "   :members:", "   :undoc-members:"]
            elif _is_callable_api(value):
                lines += [f".. autofunction:: {target}"]
            else:
                lines += _data(target, export, value, docs)
            lines += [""]
        (pages / f"{name}.rst").write_text("\n".join(lines), encoding="utf-8")
    return names


write_pages()
