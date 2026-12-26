#!/usr/bin/env bash
# Exercise all server routes with both supported transports and both clients.
set -euo pipefail
mkdir -p "$1"
reports=$(cd "$1" && pwd)
harness=conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll
pids=()
cleanup() {
  kill -TERM "${pids[@]}" 2>/dev/null || true
  for pid in "${pids[@]}"; do wait "$pid" || true; done
}
trap cleanup EXIT
start() {
  local name=$1
  shift
  : >"$reports/$name.log"
  "$@" >"$reports/$name.log" 2>&1 &
  pids+=("$!")
}
address() {
  local url
  for _ in {1..150}; do
    url=$(sed -n 's/^Listening on //p' "$reports/$1.log")
    if [[ -n "$url" ]]; then echo "$url"; return; fi
    sleep 0.2
  done
  cat "$reports/$1.log" >&2
  return 1
}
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
