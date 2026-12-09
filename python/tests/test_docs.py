"""Run every Python block in the docs that is not marked ``no_run``.

``scripts/doc_check.py`` type-checks the same blocks; together they are the
Python side of the documentation gate.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "doc_check.py"


def _doc_check() -> ModuleType:
    spec = importlib.util.spec_from_file_location("doc_check", _SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["doc_check"] = module
    spec.loader.exec_module(module)
    return module


_CHECK = _doc_check()
_BLOCKS = [block for block in _CHECK.all_blocks() if block.run and not block.ignored]


def test_the_docs_hold_python_blocks() -> None:
    assert _CHECK.all_blocks(), "no Python blocks found: the doc gate checks nothing"


@pytest.mark.parametrize("block", _BLOCKS, ids=[block.name for block in _BLOCKS])
def test_block_runs(block: object, tmp_path: Path) -> None:
    source: str = getattr(block, "source")  # noqa: B009 - the module is loaded at run time
    script = tmp_path / "block.py"
    script.write_text(source, encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stdout + result.stderr
