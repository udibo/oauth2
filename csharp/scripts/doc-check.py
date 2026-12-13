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


def emit(origin, code, run=False):
    if not code.strip():
        raise ValueError(f"Empty example in {origin}")
    name = f"Sample{len(classes)}"
    if run:
        calls.append(f"await {name}.RunAsync();")
        code = "internal static async Task RunAsync() {\nawait Task.CompletedTask;\n" + code + "\n}"
    classes.append(f'internal static class {name} {{\n#line 1 "{origin}"\n{code}\n#line default\n}}')


for folder in (root / "docs", root.parent / "docs", root / "skills"):
    for path in sorted(folder.rglob("*.md")):
        content = path.read_text()
        blocks = re.findall(r"^```(?:cs|csharp)[ \t]*\n(.*?)^```[ \t]*$", content, re.M | re.S)
        if len(blocks) != len(re.findall(r"^```(?:cs|csharp)\b", content, re.M)):
            raise ValueError(f"Unrecognized C# fence in {path}")
        for number, code in enumerate(blocks, 1):
            emit(f"{path.name}-{number}", code, True)

guide_count = len(calls)
xml_count = 0
for path in sorted((root / "src").glob("*/bin/Release/net10.0/Udibo.OAuth2*.xml")):
    if path.stem != path.parents[3].name:
        continue
    for example in ET.parse(path).iter("example"):
        if example.find("code") is None:
            raise ValueError(f"Missing example code in {path}")
        for code in example.iter("code"):
            emit(path.name, "".join(code.itertext()), code.get("run") == "true")
            xml_count += 1
if not guide_count or len(calls) - guide_count < 7:
    raise ValueError("Expected guide and API examples")
dest.write_text(preamble + "\n".join(calls + classes) + "\n")
print(f"Checking {guide_count} guide samples and {xml_count} XML examples ({len(calls)-guide_count} runnable)")
