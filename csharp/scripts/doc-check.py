"""Compile the guide fences and XML examples against the installed packages."""
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[1]
dest = Path(sys.argv[1])
preamble = """using Udibo.OAuth2;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;
"""
classes = []
calls = []


def emit(origin, code, run=False, supporting=""):
    if not code.strip():
        raise ValueError(f"Empty example in {origin}")
    name = f"Sample{len(classes)}"
    if run:
        calls.append(f"await {name}.RunAsync();")
        code = "internal static async Task RunAsync() {\nawait Task.CompletedTask;\n" + code + "\n}"
        if supporting:
            code += "\n" + supporting
    classes.append(f'internal static class {name} {{\n#line 1 "{origin}"\n{code}\n#line default\n}}')


def emit_markdown(path, required=False):
    content = path.read_text()
    blocks = re.findall(r"^```(?:cs|csharp)[ \t]*\n(.*?)^```[ \t]*$", content, re.M | re.S)
    if len(blocks) != len(re.findall(r"^```(?:cs|csharp)\b", content, re.M)):
        raise ValueError(f"Unrecognized C# fence in {path}")
    if required and not blocks:
        raise ValueError(f"Missing C# example in {path}")
    for number, code in enumerate(blocks, 1):
        origin = f"{path.relative_to(root.parent)}-{number}"
        # A complete Program.cs can declare types after its top-level statements.
        # Keep them in the sample class, outside RunAsync, so examples stay isolated.
        marker = "// Supporting types"
        body, split, supporting = code.partition(f"\n{marker}\n")
        if marker in code:
            if code.count(marker) != 1 or not split or not supporting.strip():
                raise ValueError(f"Invalid supporting types in {origin}")
            # Only remove leading imports already supplied by the consumer.
            while body.partition("\n")[0] in preamble.splitlines():
                body = body.partition("\n")[2]
        emit(origin, body, True, supporting)


for folder in (root / "docs", root.parent / "docs", root / "skills"):
    for path in sorted(folder.rglob("*.md")):
        emit_markdown(path)

guide_count = len(calls)
# The consumer runs the core README separately. The CLI uses shell commands.
for suffix in ("Identity", "Testing", "AspNetCore"):
    emit_markdown(root / "src" / f"Udibo.OAuth2.{suffix}" / "README.md", required=True)

package_count = len(calls) - guide_count
xml_count = 0
types = set()
runnable = set()
libraries = {"Udibo.OAuth2", "Udibo.OAuth2.Identity", "Udibo.OAuth2.Testing", "Udibo.OAuth2.AspNetCore"}
seen = set()
for path in sorted((root / "src").glob("*/bin/Release/net10.0/Udibo.OAuth2*.xml")):
    if path.stem != path.parents[3].name:
        continue
    for member in ET.parse(path).iter("member"):
        name = member.attrib["name"]
        if name.startswith("T:"):
            seen.add(path.stem)
            types.add(name)
            if member.find("example/code") is None:
                raise ValueError(f"Missing XML example for {name}")
        for example in member.iter("example"):
            if example.find("code") is None:
                raise ValueError(f"Missing example code for {name}")
            for code in example.iter("code"):
                run = code.get("run") == "true"
                if run:
                    runnable.add(name)
                emit(name[2:], "".join(code.itertext()), run)
                xml_count += 1
if libraries - seen:
    raise ValueError(f"Missing XML for {sorted(libraries - seen)}")
required = {"T:Udibo.OAuth2." + name for name in (
    "ResourceServer`2", "DirectClient", "AuthorizationServer`2", "Bff", "PermissionChecker",
    "Identity.MfaService", "Identity.PasskeyService")}
if required - runnable:
    raise ValueError(f"Missing runnable examples for {sorted(required - runnable)}")
if not guide_count:
    raise ValueError("Expected guide and API examples")
classes.append((root / "examples/GuideAccounts.cs").read_text())
dest.write_text(preamble + "\n".join(calls + classes) + "\n")
print(f"Checking {guide_count} guide samples, {package_count} package samples and {xml_count} XML examples across {len(types)} types ({len(runnable)} runnable)")
