"""Every Python name the export map gives as Available must import."""

from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest

EXPORTS = Path(__file__).resolve().parents[1] / "EXPORTS.md"


def _available_names() -> list[str]:
    names: list[str] = []
    for line in EXPORTS.read_text(encoding="utf-8").splitlines():
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 3 and cells[2] == "Available":
            names.extend(re.findall(r"`(udibo\.[A-Za-z0-9_.]+)`", cells[1]))
    return sorted(set(names))


def _resolve(dotted: str) -> object:
    parts = dotted.split(".")
    for split in range(len(parts), 1, -1):
        try:
            target: object = importlib.import_module(".".join(parts[:split]))
        except ModuleNotFoundError:
            continue
        for attribute in parts[split:]:
            target = getattr(target, attribute)
        return target
    raise ModuleNotFoundError(dotted)


@pytest.mark.parametrize("name", _available_names() or ["udibo.oauth2"])
def test_available_python_name_imports(name: str) -> None:
    assert _resolve(name) is not None
