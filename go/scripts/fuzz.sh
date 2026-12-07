#!/usr/bin/env bash
# Runs every Go fuzz target for the given number of seconds (default 30).
# A crashing input is written under the package's testdata/fuzz directory.
set -euo pipefail
cd "$(dirname "$0")/.."
seconds="${1:-30}"
count=0
for pkg in $(go list ./...); do
  for target in $(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true); do
    echo "== $pkg $target"
    go test -run '^$' -fuzz "^${target}\$" -fuzztime "${seconds}s" "$pkg"
    count=$((count + 1))
  done
done
if [ "$count" -lt 9 ]; then
  echo "expected at least 9 fuzz targets, found $count" >&2
  exit 1
fi
