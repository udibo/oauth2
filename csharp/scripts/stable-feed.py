"""Make the pinned local package reproducible before locked restore.

NuGet pack timestamps ZIP entries even with deterministic compilation.
Keep file bytes intact, sort entries and use a fixed timestamp without
compression so the archive hash is independent of zlib and build time.
"""
from pathlib import Path
from zipfile import ZipFile, ZipInfo

for package in Path(".feed").glob("*.nupkg"):
    with ZipFile(package) as source:
        files = {name: source.read(name) for name in source.namelist()}
    with ZipFile(package, "w") as output:
        for name, data in sorted(files.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            output.writestr(entry, data)
