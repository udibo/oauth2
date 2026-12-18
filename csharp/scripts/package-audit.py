"""Verify release archives and produce a CycloneDX inventory of runtime dependencies."""
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET
from zipfile import ZipFile

artifacts = Path("artifacts")
version = ET.parse("Directory.Build.props").findtext(".//Version")
revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
components = {}
deps = {}
projects = {p.stem.lower(): p for p in Path("src").glob("*/*.csproj")}
guides = {
    "Udibo.OAuth2": ("", "PKCE"),
    "Udibo.OAuth2.Identity": ("/guides/add-login", "Passkeys"),
    "Udibo.OAuth2.AspNetCore": ("/guides/protect-an-api", "ASP.NET-Core"),
    "Udibo.OAuth2.Testing": ("/guides/testing", "Testing"),
    "Udibo.OAuth2.Cli": ("/guides/run-a-local-identity-provider", "dotnet-tool"),
}
assert projects.keys() == {name.lower() for name in guides}
descriptions = set()
build_only = {"Microsoft.CodeAnalysis.PublicApiAnalyzers", "Microsoft.NET.ILLink.Tasks"}


def register(name, release, license_id, algorithm, digest):
    ref = f"pkg:nuget/{name}@{release}"
    component = {"type": "application" if name.endswith(".Cli") else "library", "name": name,
                 "version": release, "bom-ref": ref, "purl": ref,
                 "licenses": [{"expression": license_id}],
                 "hashes": [{"alg": algorithm, "content": digest}]}
    assert components.setdefault(ref, component) == component
    deps.setdefault(ref, set())
    return ref


for project in sorted(projects.values()):
    name = project.stem
    archive = artifacts / f"{name}.{version}.nupkg"
    with ZipFile(archive) as package, ZipFile(archive.with_suffix(".snupkg")) as symbols:
        metadata = ET.fromstring(package.read(f"{name}.nuspec")).find("{*}metadata")
        assert metadata.findtext("{*}id") == name and metadata.findtext("{*}version") == version
        guide, tag = guides[name]
        assert metadata.findtext("{*}projectUrl") == "https://www.udibo.com/docs/oauth2/csharp" + guide, name
        assert tag in metadata.findtext("{*}tags", "").split(), name
        description = metadata.findtext("{*}description", "").strip()
        assert description and description != "Package Description" and description not in descriptions, name
        descriptions.add(description)
        assert metadata.findtext("{*}license") == "MIT"
        assert metadata.find("{*}repository").get("commit") == revision
        assert package.read(metadata.findtext("{*}icon")) == Path("icon.png").read_bytes()
        assert package.read(metadata.findtext("{*}readme")) == (project.parent / "README.md").read_bytes()
        prefix = "tools/net10.0/any" if name.endswith(".Cli") else "lib/net10.0"
        assert package.read(f"{prefix}/{name}.dll")[:2] == b"MZ"
        assert symbols.read(f"{prefix}/{name}.pdb")[:4] == b"BSJB"
        if not name.endswith(".Cli"):
            assert ET.fromstring(package.read(f"{prefix}/{name}.xml")).findall(".//member")
    source = project.parent / f"obj/Release/net10.0/{name}.sourcelink.json"
    assert f"raw.githubusercontent.com/udibo/oauth2/{revision}/" in source.read_text()
    ref = register(name, version, "MIT", "SHA-256", sha256(archive.read_bytes()).hexdigest())
    lock = json.loads(project.with_name("packages.lock.json").read_text())["dependencies"]["net10.0"]
    ids = {}
    for dep, entry in lock.items():
        if dep in build_only:
            continue
        if entry["type"] == "Project":
            ids[dep] = f"pkg:nuget/{projects[dep.lower()].stem}@{version}"
        else:
            resolved = entry["resolved"]
            path = Path(".packages") / dep.lower() / resolved / (dep.lower() + ".nuspec")
            license_id = ET.parse(path).findtext(".//{*}license")
            assert license_id
            ids[dep] = register(dep, resolved, license_id, "SHA-512", b64decode(entry["contentHash"]).hex())
    for dep, dep_ref in ids.items():
        entry = lock[dep]
        if entry["type"] == "Direct":
            deps[ref].add(dep_ref)
        if entry["type"] != "Project":
            deps[dep_ref].update(ids[key] for key in entry.get("dependencies", {}) if key in ids)
    for item in ET.parse(project).iter("ProjectReference"):
        if item.get("OutputItemType") != "Analyzer":
            deps[ref].add(ids[Path(item.get("Include")).stem.lower()])

assert all(children <= components.keys() for children in deps.values())
bill = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [components[key] for key in sorted(components)],
        "dependencies": [{"ref": key, "dependsOn": sorted(deps[key])} for key in sorted(deps)]}
(artifacts / "csharp.cdx.json").write_text(json.dumps(bill, indent=2) + "\n")
print(f"Verified {len(projects)} archives and symbol packages, {len(components)} SBOM components")
