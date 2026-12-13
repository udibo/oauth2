#!/usr/bin/env bash
set -euo pipefail
logs=$(mktemp -d)
bundle exec ruby conformance/server.rb >"$logs/server" 2>&1 &
server=$!
(cd ../typescript && exec node conformance/client-harness.ts) >"$logs/client" 2>&1 &
client=$!
trap 'kill "$server" "$client" 2>/dev/null || true; wait || true' EXIT
for _ in {1..150}; do
  left=$(sed -n 's/^Listening on //p' "$logs/server")
  right=$(sed -n 's/^Listening on //p' "$logs/client")
  if [[ -n "$left" && -n "$right" ]]; then
    node ../conformance/runner/src/cli.ts --target "$left" --client-target "$right" --lang ruby
    exit
  fi
  kill -0 "$server" "$client"
  sleep 0.1
done
echo "Cross harnesses failed to start" >&2
exit 1
