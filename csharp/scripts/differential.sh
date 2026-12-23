#!/usr/bin/env bash
# Run after building the C# server harness and installing the frozen Node workspaces.
set -euo pipefail
dir=${1:-$(mktemp -d)}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
: >"$dir/csharp.log"
: >"$dir/typescript.log"
dotnet conformance/bin/Release/net10.0/Udibo.OAuth2.Conformance.dll --server >"$dir/csharp.log" 2>&1 &
cs=$!
(cd ../typescript && exec node conformance/harness.ts) >"$dir/typescript.log" 2>&1 &
ts=$!
cleanup() {
  kill -TERM "$cs" "$ts" 2>/dev/null || true
  wait "$cs" || true
  wait "$ts" || true
}
trap cleanup EXIT
for _ in {1..150}; do
  right=$(sed -n 's/^Listening on //p' "$dir/csharp.log")
  left=$(sed -n 's/^Listening on //p' "$dir/typescript.log")
  if [[ -n "$right" && -n "$left" ]]; then
    cd ../conformance/runner
    node src/differential-cli.ts --left "$left" --right "$right" --right-name csharp \
      --seed "${SEED:-1}" --runs "${RUNS:-50}" --steps "${STEPS:-30}" --report "$dir/differential.json"
    exit 0
  fi
  sleep 0.2
done
cat "$dir/csharp.log" "$dir/typescript.log"
exit 1
