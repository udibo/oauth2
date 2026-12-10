"""Run every Python block in the docs that is not marked ``no_run``.

``scripts/doc_check.py`` type-checks the same blocks; together they are the
Python side of the documentation gate.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tomllib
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


_SKILL = Path(__file__).resolve().parent.parent / "skills" / "udibo-oauth2-python" / "SKILL.md"
_REPO_BLOB = "https://github.com/udibo/oauth2/blob/main/"


def test_the_skill_targets_the_package_version() -> None:
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    version = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
    skill = _SKILL.read_text(encoding="utf-8")
    assert f'  version: "{version}"\n' in skill
    assert f'  targets: "udibo-oauth2=={version}"\n' in skill
    pins = re.findall(r"udibo-oauth2(?:\[[a-z,]+\])?==([0-9][^\s\"']*)", skill)
    assert len(pins) >= 2  # the targets line and the install command
    assert set(pins) == {version}, f"stale pins: {pins}"


def test_every_repository_link_in_the_skill_exists() -> None:
    root = Path(__file__).resolve().parent.parent.parent
    links = [
        rest.split(")", 1)[0] for rest in _SKILL.read_text(encoding="utf-8").split(_REPO_BLOB)[1:]
    ]
    assert links
    missing = [link for link in links if not (root / link).is_file()]
    assert not missing
