#!/usr/bin/env bash
# Exercise all server routes with both supported transports and both clients.
set -euo pipefail
mkdir -p "$1"
reports=$(cd "$1" && pwd)
harness=conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll
source scripts/harness.sh
start bff-core dotnet "$harness" --bff
start bff-aspnet dotnet "$harness" --bff-aspnet
start identity dotnet "$harness" --identity
start core dotnet "$harness" --server
start aspnet dotnet "$harness" --aspnet
start client dotnet "$harness"
start typescript bash -c 'cd ../typescript && exec node conformance/client-harness.ts'
client=$(address client)
ts=$(address typescript)
cd ../conformance/runner
CONFORMANCE_HARNESS_LOG="$reports/identity.log" node src/cli.ts --lang csharp --identity-target "$(address identity)" --junit "$reports/identity.xml"
for mode in core aspnet; do
  node src/cli.ts --lang csharp --bff-target "$(address "bff-$mode")" --junit "$reports/bff-$mode.xml"
  server=$(address "$mode")
  node src/cli.ts --lang csharp --target "$server" --junit "$reports/$mode.xml"
  node src/cli.ts --lang csharp --target "$server" --client-target "$ts" --junit "$reports/$mode-typescript.xml"
  node src/cli.ts --lang csharp --target "$server" --client-target "$client" --junit "$reports/$mode-csharp.xml"
done
