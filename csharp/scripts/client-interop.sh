#!/usr/bin/env bash
# Run from csharp/ after building the harness and installing both frozen workspaces.
set -euo pipefail
reports=${1:-$(mktemp -d)}
mkdir -p "$reports"
reports=$(cd "$reports" && pwd)
source scripts/harness.sh
harness=conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll
start client dotnet "$harness"
start typescript bash -c 'cd ../typescript && exec node conformance/harness.ts'
client=$(address client)
server=$(address typescript)
cd ../conformance/runner
node src/cli.ts --lang csharp --client-target "$client" --junit "$reports/client.xml"
node src/cli.ts --lang csharp --client-target "$client" --target "$server" --junit "$reports/cross.xml"
cd ../../csharp
start resource dotnet "$harness" --resource-issuer "$server"
resource=$(address resource)
node scripts/resource-interop.ts "$server" "$resource"
