"""Documentation gate for public fields.

ruff's ``D`` rules make every public module, class, function and method carry
a docstring. This adds what they cannot see, as TypeScript's ``doc-lint.ts``
and Rust's ``missing_docs`` do: every field of a class a public module
exports (dataclass fields, TypedDict keys, NamedTuple fields, Protocol and
class attributes) is documented, either by an attribute docstring right
below it or by an entry in the class docstring's ``Attributes:`` section.

Run from ``python/``::

    uv run python scripts/doc_lint.py
"""

from __future__ import annotations

import ast
import importlib
import inspect
import pkgutil
import re
import sys
from collections.abc import Iterator
from pathlib import Path

PACKAGE = "udibo.oauth2"
SKIPPED_MODULES = ("udibo.oauth2.cli.__main__",)
_ATTRIBUTE_ENTRY = re.compile(r"^\s{4}(\w+)(?:\s*\([^)]*\))?:", re.MULTILINE)


def public_modules() -> Iterator[str]:
    """Every importable module of the package whose dotted path has no private part."""
    package = importlib.import_module(PACKAGE)
    yield PACKAGE
    for module in pkgutil.walk_packages(package.__path__, f"{PACKAGE}."):
        name = module.name
        if name in SKIPPED_MODULES or any(part.startswith("_") for part in name.split(".")):
            continue
        yield name


def exported_classes() -> dict[str, type]:
    """Every class a public module lists in ``__all__``, keyed by its defining path."""
    found: dict[str, type] = {}
    for name in public_modules():
        module = importlib.import_module(name)
        for export in getattr(module, "__all__", ()):
            value = getattr(module, export, None)
            if inspect.isclass(value) and value.__module__.startswith(PACKAGE):
                found[f"{value.__module__}.{value.__qualname__}"] = value
    return found


def documented_in_class_docstring(docstring: str) -> set[str]:
    """The names an ``Attributes:`` section of ``docstring`` lists."""
    _, _, section = docstring.partition("Attributes:")
    if not section:
        return set()
    names: set[str] = set()
    for line in section.splitlines()[1:]:
        if line.strip() and not line.startswith("    "):
            break
        match = _ATTRIBUTE_ENTRY.match(line)
        if match:
            names.add(match.group(1))
    return names


def _class_node(path: Path, qualname: str) -> ast.ClassDef | None:
    nodes: list[ast.stmt] = ast.parse(path.read_text(encoding="utf-8")).body
    found: ast.ClassDef | None = None
    for part in qualname.split("."):
        found = next(
            (node for node in nodes if isinstance(node, ast.ClassDef) and node.name == part), None
        )
        if found is None:
            return None
        nodes = found.body
    return found


def undocumented_fields(cls: type) -> list[str]:
    """The public annotated fields of ``cls`` that carry no documentation."""
    source = inspect.getsourcefile(cls)
    if source is None:
        return []
    node = _class_node(Path(source), cls.__qualname__)
    if node is None:
        return []
    listed = documented_in_class_docstring(ast.get_docstring(node) or "")
    missing: list[str] = []
    for index, statement in enumerate(node.body):
        if not (isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name)):
            continue
        name = statement.target.id
        if name.startswith("_") or name in listed:
            continue
        following = node.body[index + 1] if index + 1 < len(node.body) else None
        if (
            isinstance(following, ast.Expr)
            and isinstance(following.value, ast.Constant)
            and isinstance(following.value.value, str)
        ):
            continue
        missing.append(name)
    return missing


def problems() -> list[str]:
    """One line per undocumented field, as ``module.Class.field``."""
    lines: list[str] = []
    for path, cls in sorted(exported_classes().items()):
        lines.extend(f"{path}.{name}" for name in undocumented_fields(cls))
    return lines


def main() -> int:
    """Print every undocumented field and answer 1 when there is any."""
    found = problems()
    for line in found:
        print(f"undocumented field: {line}", file=sys.stderr)
    print(f"{len(found)} undocumented public fields")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
