"""Access to the repository's shared spec and conformance files for tests."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import yaml

from udibo.oauth2._crypto.encoding import decode_base64url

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


def load_script(name: str, path: Path) -> ModuleType:
    """Import the script at ``path`` under ``name`` and register it in ``sys.modules``."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    sys.path.insert(0, str(path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(path.parent))
    return module


def header_of(jwt: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(decode_base64url(jwt.split(".", maxsplit=1)[0])))
