"""Documentation gate: type-check every Python block in the docs, as CI does for the package.

Every fenced ``python`` block in ``README.md``, ``docs/**/*.md`` and the
repository's shared ``../docs/**/*.md`` is written out as a module and checked
with pyright (strict) and mypy (strict), so a snippet that stops matching the
API fails CI as a broken source file does. ``tests/test_docs.py`` also runs
every block not marked ``no_run``.

A block is a whole module. Names the prose supplies (``load_client``, a
database handle) are declared in a prelude: an HTML comment straight before the
block, which a reader never sees::

    <!-- prelude
    async def load_client(client_id: str) -> Client: ...
    -->

Info-string words after ``python``:

- ``no_run``: type-checked but not run, for a block that starts a server or
  calls a remote service.
- ``ignore``: neither checked nor run, for a shape quoted for reading. The
  count of these is capped by ``IGNORE_BUDGET`` and can only go down.

Run from ``python/``: ``uv run python scripts/doc_check.py``.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = ROOT.parent
BUILD = ROOT / "build" / "doc-check"
IGNORE_BUDGET = 0
"""How many ``ignore`` blocks the docs may hold. Lower it when one stops needing the opt-out."""

_FENCE = re.compile(r"^(?P<indent> {0,3})(?P<fence>`{3,}|~{3,})(?P<info>[^\n`]*)$")
_PRELUDE = re.compile(r"\A<!--\s*prelude\s*\n(?P<code>.*?)-->\s*\Z", re.DOTALL)


@dataclass(frozen=True, slots=True)
class Block:
    """One fenced Python block and where it came from."""

    path: Path
    line: int
    code: str
    prelude: str
    run: bool
    ignored: bool

    @property
    def name(self) -> str:
        """A module name unique to the block: its file and first line."""
        relative = self.path.relative_to(REPOSITORY).with_suffix("")
        slug = re.sub(r"[^0-9A-Za-z]+", "_", str(relative)).strip("_").lower()
        return f"doc_{slug}_l{self.line}"

    @property
    def source(self) -> str:
        """The module checked and run: the prelude, then the block."""
        header = f"# {self.path.relative_to(REPOSITORY)}:{self.line}\n"
        return header + self.prelude + self.code


def markdown_files() -> list[Path]:
    """The pages whose Python blocks are checked."""
    files = [ROOT / "README.md"]
    files += sorted((ROOT / "docs").rglob("*.md"))
    files += sorted((REPOSITORY / "docs").rglob("*.md"))
    return [path for path in files if path.is_file()]


def blocks_of(path: Path) -> list[Block]:
    """Every fenced Python block in ``path``, with its prelude."""
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    found: list[Block] = []
    index = 0
    while index < len(lines):
        opening = _FENCE.match(lines[index].rstrip("\n"))
        if opening is None:
            index += 1
            continue
        fence, words = opening["fence"], opening["info"].split()
        start = index
        index += 1
        body: list[str] = []
        while index < len(lines):
            closing = _FENCE.match(lines[index].rstrip("\n"))
            if (
                closing is not None
                and closing["fence"].startswith(fence)
                and not closing["info"].strip()
            ):
                break
            body.append(lines[index])
            index += 1
        index += 1
        if not words or words[0] not in ("python", "py"):
            continue
        before = "".join(lines[:start])
        prelude = _PRELUDE.search(before[before.rfind("<!--") :]) if "<!--" in before else None
        found.append(
            Block(
                path=path,
                line=start + 1,
                code="".join(body),
                prelude=prelude["code"] if prelude else "",
                run="no_run" not in words[1:],
                ignored="ignore" in words[1:],
            )
        )
    return found


def all_blocks() -> list[Block]:
    """Every Python block in every checked page."""
    return [block for path in markdown_files() for block in blocks_of(path)]


def _write(blocks: list[Block]) -> list[Path]:
    shutil.rmtree(BUILD, ignore_errors=True)
    BUILD.mkdir(parents=True)
    written: list[Path] = []
    for block in blocks:
        target = BUILD / f"{block.name}.py"
        target.write_text(block.source, encoding="utf-8")
        written.append(target)
    (BUILD / "pyrightconfig.json").write_text(
        json.dumps(
            {
                "include": ["."],
                "pythonVersion": "3.11",
                "typeCheckingMode": "strict",
                "reportUnusedImport": False,
                "reportUnusedVariable": False,
                "reportUnusedFunction": False,
            }
        ),
        encoding="utf-8",
    )
    return written


_LINK = re.compile(r"\]\((?P<target>[^)\s]+)\)")
_HEADING = re.compile(r"^#{1,6}\s+(?P<text>.+?)\s*$", re.MULTILINE)


def _slug(heading: str) -> str:
    """GitHub's anchor for a heading: lower case, punctuation dropped, spaces to dashes."""
    text = re.sub(r"[`*_]", "", heading).strip().lower()
    return re.sub(r"\s", "-", re.sub(r"[^\w\- ]", "", text))


def _anchors(path: Path) -> set[str]:
    text = re.sub(
        r"^```.*?^```", "", path.read_text(encoding="utf-8"), flags=re.MULTILINE | re.DOTALL
    )
    return {_slug(match["text"]) for match in _HEADING.finditer(text)}


def broken_links() -> list[str]:
    """Relative links in the Python pages whose file, or heading, does not exist.

    The pages are the documentation, the examples' READMEs and ``llms.txt``.
    """
    pages = [path for path in markdown_files() if path.is_relative_to(ROOT)]
    pages += sorted((ROOT / "examples").rglob("*.md"))
    pages.append(ROOT / "llms.txt")
    broken: list[str] = []
    for page in pages:
        text = re.sub(
            r"^```.*?^```", "", page.read_text(encoding="utf-8"), flags=re.MULTILINE | re.DOTALL
        )
        for match in _LINK.finditer(text):
            target = match["target"]
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):
                continue
            file_part, _, anchor = target.partition("#")
            resolved = (page.parent / file_part).resolve() if file_part else page
            where = f"{page.relative_to(REPOSITORY)}: {target}"
            if not resolved.exists():
                broken.append(f"{where} (no such file)")
            elif anchor and resolved.suffix == ".md" and anchor not in _anchors(resolved):
                broken.append(f"{where} (no such heading)")
    return broken


def main() -> int:
    """Check every block and link; return the process exit status."""
    if broken := broken_links():
        print("\n".join(broken))
        print(f"{len(broken)} broken links")
        return 1
    blocks = all_blocks()
    ignored = [block for block in blocks if block.ignored]
    if len(ignored) > IGNORE_BUDGET:
        for block in ignored:
            print(f"{block.path.relative_to(REPOSITORY)}:{block.line}: ignored block")
        print(f"{len(ignored)} ignored blocks exceed the budget of {IGNORE_BUDGET}")
        return 1
    if len(ignored) < IGNORE_BUDGET:
        print(f"Only {len(ignored)} blocks are ignored: lower IGNORE_BUDGET to {len(ignored)}")
        return 1
    checked = [block for block in blocks if not block.ignored]
    files = _write(checked)
    if not files:
        print("no Python blocks to check")
        return 0
    status = 0
    pyright = subprocess.run(  # noqa: S603 - runs pyright on this repository's docs
        [sys.executable, "-m", "pyright", "-p", str(BUILD / "pyrightconfig.json")],
        check=False,
    )
    status |= pyright.returncode
    mypy = subprocess.run(  # noqa: S603 - runs mypy on this repository's docs
        [
            sys.executable,
            "-m",
            "mypy",
            "--strict",
            "--python-version",
            "3.11",
            "--disable-error-code",
            "unused-ignore",
            # A prelude declares what the prose supplies with an ``...`` body.
            "--disable-error-code",
            "empty-body",
            *map(str, files),
        ],
        check=False,
    )
    status |= mypy.returncode
    print(f"checked {len(files)} Python blocks from {len(markdown_files())} pages")
    return 1 if status else 0


if __name__ == "__main__":
    raise SystemExit(main())
