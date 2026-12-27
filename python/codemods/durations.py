"""Print a proposed duration migration for one Python source file.

Review the diff before applying it. Handles directly imported constructors and
factories with integer literals. Check shadowing, dynamic calls, polling,
custom device stores and transport implementations manually.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

_OPTIONS = {
    "HttpLimits": {"timeout"},
    "MemoryDeviceAuthorizationService": {"lifetime", "interval"},
    "MemoryAuthorizationCodeService": {"lifetime"},
    "DeviceAuthorization": {"interval"},
    "default_token_policy": {
        "access_token_lifetime",
        "refresh_token_lifetime",
        "refresh_token_max_lifetime",
    },
    "authorization_code_service_defaults": {"lifetime"},
}


def _bindings(tree: ast.Module) -> dict[str, str]:
    imports = {
        item.asname or item.name: item.name
        for statement in tree.body
        if isinstance(statement, ast.ImportFrom)
        and statement.level == 0
        and statement.module
        and (statement.module == "udibo.oauth2" or statement.module.startswith("udibo.oauth2."))
        for item in statement.names
        if item.name in _OPTIONS
    }
    # Skip the entire binding if another scope could mean something else.
    for node in ast.walk(tree):
        if isinstance(node, ast.alias):
            if node.name == "*":
                return {}
            if any(
                isinstance(stmt, ast.ImportFrom)
                and stmt.level == 0
                and stmt.module
                and (stmt.module == "udibo.oauth2" or stmt.module.startswith("udibo.oauth2."))
                and node in stmt.names
                and node.name == imports.get(node.asname or node.name)
                for stmt in tree.body
            ):
                continue
            imports.pop(node.asname or node.name.split(".")[0], None)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            imports.pop(node.id, None)
        elif isinstance(node, ast.arg):
            imports.pop(node.arg, None)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or (
            isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name
        ):
            imports.pop(node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            imports.pop(node.rest, None)
    return imports


def migrate(source: str) -> str:
    """Return source with unambiguous numeric duration literals wrapped."""
    tree = ast.parse(source)
    imports = _bindings(tree)
    lines = source.encode().splitlines(keepends=True)
    edits: list[tuple[int, int, int]] = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
            continue
        name = imports.get(call.func.id)
        if name is None:
            continue
        values = [k.value for k in call.keywords if k.arg in _OPTIONS[name]]
        if name == "HttpLimits":
            values.extend(call.args[:1])
        for value in values:
            if (
                isinstance(value, ast.Constant)
                and type(value.value) is int
                and value.end_col_offset is not None
                and value.lineno == value.end_lineno
            ):
                edits.append((value.lineno - 1, value.col_offset, value.end_col_offset))
    if not edits:
        return source
    alias = "_oauth_duration"
    while alias in source:
        alias += "_"
    for row, start, end in sorted(edits, reverse=True):
        line = lines[row]
        lines[row] = (
            line[:start] + alias.encode() + b"(seconds=" + line[start:end] + b")" + line[end:]
        )
    first = next(
        stmt
        for stmt in tree.body
        if isinstance(stmt, ast.ImportFrom)
        and stmt.module
        and stmt.module.startswith("udibo.oauth2")
    )
    lines.insert(first.lineno - 1, f"from datetime import timedelta as {alias}\n".encode())
    result = b"".join(lines).decode()
    ast.parse(result)
    return result


if __name__ == "__main__":
    sys.stdout.write(migrate(Path(sys.argv[1]).read_text(encoding="utf-8")))
