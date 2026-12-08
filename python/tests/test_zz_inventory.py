"""Gates that keep the port's inventories honest. Named to run last."""

from __future__ import annotations

import re
from pathlib import Path

from tests._shared import SPEC, VECTORS, loaded_specs, loaded_vectors

PYTHON = Path(__file__).resolve().parents[1]


def _pending(heading: str, suffix: str) -> set[str]:
    text = (PYTHON / "VECTORS.md").read_text(encoding="utf-8")
    section = text.split(f"## {heading}", 1)[1].split("\n## ", 1)[0] if heading in text else ""
    return set(re.findall(rf"^- `([^`]+\{suffix})`", section, re.MULTILINE))


def _pending_vectors() -> set[str]:
    return _pending("Not yet replayed", ".json")


def test_every_spec_file_is_checked_or_pending() -> None:
    files = {path.name for path in SPEC.glob("*.yaml")}
    pending = _pending("Spec files not yet checked", ".yaml")
    assert not (unknown := files - loaded_specs - pending), (
        f"spec files no test checks and VECTORS.md does not list as pending: {sorted(unknown)}"
    )
    assert not (stale := pending & loaded_specs), (
        f"VECTORS.md lists checked spec files as pending; remove them: {sorted(stale)}"
    )


def test_every_vector_file_is_replayed_or_pending() -> None:
    files = {path.name for path in VECTORS.glob("*.json")}
    pending = _pending_vectors()
    assert not (unknown := files - loaded_vectors - pending), (
        f"vector files no test loads and VECTORS.md does not list as pending: {sorted(unknown)}"
    )
    assert not (stale := pending & loaded_vectors), (
        f"VECTORS.md lists replayed files as pending; remove them: {sorted(stale)}"
    )
    assert not (missing := pending - files), f"VECTORS.md lists files that do not exist: {missing}"
