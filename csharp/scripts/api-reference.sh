#!/usr/bin/env bash
# Build from the release revision, with the locked projects already restored.
set -euo pipefail
version=2.82.0
python3 - "$version" <<'PY'
from datetime import datetime, UTC, timedelta
import runpy
import sys

published = runpy.run_path("scripts/release-age.py")["published"]
if published(("docfx", sys.argv[1])) > datetime.now(UTC) - timedelta(days=3):
    sys.exit("DocFX release is less than three days old")
PY
dotnet tool install docfx --tool-path artifacts/tools --version "$version"
artifacts/tools/docfx docfx.json --warningsAsErrors
for page in index Udibo.OAuth2.{ResourceServer-2,DirectClient,Bff,AuthorizationServer-2,PermissionChecker,Identity.MfaService,Identity.PasskeyService}; do
  test -s "artifacts/reference/$page.html"
done
