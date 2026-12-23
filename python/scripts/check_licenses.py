"""Check that every runtime dependency is under a permissive licence.

Run from ``python/`` after ``uv sync``::

    uv run python scripts/check_licenses.py

It reads the locked runtime closure (every extra, no dev tools) from
``uv export`` and each installed distribution's metadata: the
``License-Expression`` when there is one, else the ``License`` field, else the
trove classifiers. The allowed licences match ``rust/deny.toml``, plus the
permissive ones only Python packages use. A distribution not installed on
this platform (such as Windows-only ``colorama``) is reported and skipped.
"""

from __future__ import annotations

import importlib.metadata
import re
import subprocess
import sys

ALLOWED: frozenset[str] = frozenset(
    {
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "MIT",
        "MIT-0",
        "PSF-2.0",
        "Python-2.0",
        "Unicode-3.0",
        "Zlib",
    }
)

# Free-text License fields and trove classifiers, mapped to SPDX.
ALIASES: dict[str, str] = {
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "mit": "MIT",
    "mit license": "MIT",
    "isc license (iscl)": "ISC",
    "psf-2.0": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
}

_RUNTIME_EXPORT = [
    "uv",
    "export",
    "--no-dev",
    "--all-extras",
    "--format",
    "requirements.txt",
    "--no-emit-project",
    "--no-hashes",
    "--quiet",
]


def runtime_names() -> list[str]:
    """The distribution names in the locked runtime closure."""
    out = subprocess.run(_RUNTIME_EXPORT, check=True, capture_output=True, text=True).stdout  # noqa: S603
    names = {
        re.split(r"[=;\s\[]", line, maxsplit=1)[0].lower()
        for line in out.splitlines()
        if line and not line.startswith(("#", " "))
    }
    return sorted(names)


def licences_of(metadata: importlib.metadata.PackageMetadata) -> list[list[str]]:
    """The licence choices a distribution offers: one list per alternative, all of which apply."""
    expression = metadata.get("License-Expression")
    if expression:
        alternatives = re.split(r"\s+OR\s+", expression.replace("(", "").replace(")", ""))
        return [re.split(r"\s+AND\s+", alternative.strip()) for alternative in alternatives]
    text = (metadata.get("License") or "").strip().lower()
    if text in ALIASES:
        return [[ALIASES[text]]]
    classifiers = [
        value.rsplit("::", 1)[-1].strip().lower()
        for value in metadata.get_all("Classifier") or []
        if value.startswith("License ::")
    ]
    mapped = [ALIASES[value] for value in classifiers if value in ALIASES]
    return [[licence] for licence in mapped]


def main() -> int:
    """Print each dependency's licence and answer 1 when one is not allowed."""
    failures: list[str] = []
    for name in runtime_names():
        try:
            metadata = importlib.metadata.metadata(name)
        except importlib.metadata.PackageNotFoundError:
            print(f"{name:28} not installed on this platform; skipped")
            continue
        choices = licences_of(metadata)
        allowed = any(choice and all(item in ALLOWED for item in choice) for choice in choices)
        shown = " OR ".join(" AND ".join(choice) for choice in choices) or "unknown"
        print(f"{name:28} {shown}")
        if not allowed:
            failures.append(f"{name} is under {shown}, which is not on the allowed list")
    for failure in failures:
        print(f"error: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
