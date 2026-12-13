#!/usr/bin/env bash
# Run from csharp/ after building the harness and installing both frozen workspaces.
set -euo pipefail
reports=${1:-$(mktemp -d)}
mkdir -p "$reports"
reports=$(cd "$reports" && pwd)
: >"$reports/client.log"
: >"$reports/typescript.log"
: >"$reports/resource.log"
dotnet conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll >"$reports/client.log" 2>&1 &
client_pid=$!
(cd ../typescript && exec node conformance/harness.ts) >"$reports/typescript.log" 2>&1 &
server_pid=$!
cleanup() {
  if [[ -n "${resource_pid:-}" ]]; then kill -TERM "$resource_pid" 2>/dev/null || true; wait "$resource_pid" || true; fi
  kill -TERM "$client_pid" "$server_pid" 2>/dev/null || true
  wait "$client_pid" || true
  wait "$server_pid" || true
}
trap cleanup EXIT
for _ in {1..150}; do
  client=$(sed -n 's/^Listening on //p' "$reports/client.log")
  server=$(sed -n 's/^Listening on //p' "$reports/typescript.log")
  if [[ -n "$client" && -n "$server" ]]; then
    cd ../conformance/runner
    node src/cli.ts --lang csharp --client-target "$client" --junit "$reports/client.xml"
    node src/cli.ts --lang csharp --client-target "$client" --target "$server" --junit "$reports/cross.xml"
    cd ../../csharp
    dotnet conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll --resource-issuer "$server" >"$reports/resource.log" 2>&1 &
    resource_pid=$!
    for _ in {1..150}; do
      resource=$(sed -n "s/^Listening on //p" "$reports/resource.log")
      if [[ -n "$resource" ]]; then break; fi
      sleep 0.2
    done
    if [[ -z "$resource" ]]; then cat "$reports/resource.log"; exit 1; fi
    node scripts/resource-interop.ts "$server" "$resource"
    exit 0
  fi
  sleep 0.2
done
cat "$reports/client.log" "$reports/typescript.log"
exit 1
