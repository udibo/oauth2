#!/usr/bin/env bash
# Run after building the C# server harness and installing the frozen Node workspaces.
set -euo pipefail
reports=${1:-$(mktemp -d)}
mkdir -p "$reports"
reports=$(cd "$reports" && pwd)
source scripts/harness.sh
start csharp dotnet conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll --server
start typescript bash -c 'cd ../typescript && exec node conformance/harness.ts'
right=$(address csharp)
left=$(address typescript)
cd ../conformance/runner
node src/differential-cli.ts --left "$left" --right "$right" --right-name csharp \
  --seed "${SEED:-1}" --runs "${RUNS:-50}" --steps "${STEPS:-30}" --report "$reports/differential.json"
