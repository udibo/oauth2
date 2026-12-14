#!/usr/bin/env bash
set -euo pipefail
log=$(mktemp)
(cd ../typescript && exec node conformance/harness.ts) >"$log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for _ in {1..150}; do
  if grep -q '^Listening on ' "$log"; then
    export CROSS_TARGET
    CROSS_TARGET=$(sed -n 's/^Listening on //p' "$log" | head -1)
    bundle exec ruby -Itest test/client_suite_test.rb
    bundle exec ruby conformance/typescript_tokens.rb
    exit
  fi
  kill -0 "$pid" || { head -12 "$log"; exit 1; }
  sleep 0.1
done
echo "TypeScript harness failed to start" >&2
exit 1
