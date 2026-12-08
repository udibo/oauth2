"""Generate src/udibo/oauth2/server/_public_suffix_rules.py from the TypeScript snapshot.

The TypeScript package owns the Public Suffix List snapshot
(typescript/src/server/public-suffix/rules.ts, refreshed by ``pnpm psl:update``
and checked against publicsuffix.org on a schedule). Python copies it so both
languages bound wildcard redirect URIs with the same list.

    uv run python scripts/public_suffix.py          # regenerate
    uv run python scripts/public_suffix.py --check  # fail when out of date
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT.parent / "typescript" / "src" / "server" / "public-suffix" / "rules.ts"
TARGET = ROOT / "src" / "udibo" / "oauth2" / "server" / "_public_suffix_rules.py"
RULE = re.compile(r"!?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*")


def render() -> str:
    """Return the generated module's text."""
    source = SOURCE.read_text(encoding="utf-8")
    info = dict(re.findall(r"^  (source|retrieved|sha256|ruleCount): (.+),$", source, re.MULTILINE))
    literal = re.search(r'export const PUBLIC_SUFFIX_RULES =\s*("(?:[^"\\]|\\n)*");', source)
    if literal is None or set(info) != {"source", "retrieved", "sha256", "ruleCount"}:
        raise SystemExit(f"{SOURCE} no longer has the expected shape")
    rules = json.loads(literal.group(1)).split("\n")
    if len(rules) != int(info["ruleCount"]) or not all(RULE.fullmatch(rule) for rule in rules):
        raise SystemExit(f"{SOURCE} holds an unexpected rule")
    lines = [
        '"""The ICANN and private Public Suffix List.',
        "",
        "Generated from the TypeScript snapshot by scripts/public_suffix.py; do not edit.",
        '"""',
        "",
        "from typing import Final",
        "",
        f"SOURCE: Final = {info['source']}",
        f"RETRIEVED: Final = {info['retrieved']}",
        f"SHA256: Final = {info['sha256']}",
        f"RULE_COUNT: Final = {int(info['ruleCount'])}",
        "",
        "# One rule per line, punycode encoded, exactly as publicsuffix.org writes them.",
        'RULES: Final = """\\',
        *rules,
        '"""',
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    """Regenerate the module, or with --check fail when it is out of date."""
    text = render()
    if "--check" in sys.argv[1:]:
        if not TARGET.exists() or TARGET.read_text(encoding="utf-8") != text:
            raise SystemExit(
                f"{TARGET.relative_to(ROOT)} is out of date: "
                "run uv run python scripts/public_suffix.py"
            )
        return
    TARGET.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
