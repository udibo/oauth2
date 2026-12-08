"""Access to the repository's shared spec and conformance files for tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

REPOSITORY = Path(__file__).resolve().parents[2]
SPEC = REPOSITORY / "spec"
CONFORMANCE = REPOSITORY / "conformance"
VECTORS = CONFORMANCE / "vectors"

loaded_specs: set[str] = set()
"""Spec files a test module has loaded, recorded at collection time."""

loaded_vectors: set[str] = set()
"""Vector files a test module has loaded, recorded at collection time."""


def vector(name: str) -> Any:
    """Load ``conformance/vectors/<name>`` and record that a test replays it."""
    loaded_vectors.add(name)
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def spec(name: str) -> Any:
    """Load ``spec/<name>`` and record that a test checks the package against it."""
    loaded_specs.add(name)
    return yaml.safe_load((SPEC / name).read_text(encoding="utf-8"))
