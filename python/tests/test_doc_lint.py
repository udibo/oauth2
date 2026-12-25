"""The public-field documentation gate (``scripts/doc_lint.py``)."""

from __future__ import annotations

import inspect
from pathlib import Path
from types import ModuleType

from ._shared import load_script

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "doc_lint.py"


def _doc_lint() -> ModuleType:
    return load_script("doc_lint", _SCRIPT)


_LINT = _doc_lint()


class _Example:
    """An example."""

    documented: int
    """Documented."""
    bare: str
    _private: int


def test_every_public_field_is_documented() -> None:
    """Every field of an exported class has an attribute docstring or an Attributes entry."""
    assert _LINT.problems() == []


def test_an_attributes_section_documents_the_names_it_lists() -> None:
    """Only the entries of the Attributes section count, not later sections."""
    docstring = """A thing.

    Attributes:
        name: The name.
        size (int): The size,
            over two lines.

    Raises:
        ValueError: When it is wrong.
    """
    assert _LINT.documented_in_class_docstring(inspect.cleandoc(docstring)) == {"name", "size"}


def test_a_field_without_documentation_is_reported() -> None:
    """A field with neither form of documentation is named."""
    assert _LINT.undocumented_fields(_Example) == ["bare"]
