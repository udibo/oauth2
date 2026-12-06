#!/usr/bin/env bash
# Runs every fuzz target for the given number of seconds (default 30), each
# seeded from the shared conformance vectors. A crash fails the run and
# leaves its input in artifacts/<target>/.
set -euo pipefail
seconds="${1:-30}"
cd "$(dirname "$0")"
node seed.ts
cargo +nightly fuzz build -O
for target in $(cargo +nightly fuzz list); do
  echo "== $target (${seconds}s)"
  cargo +nightly fuzz run -O "$target" "corpus/$target" -- \
    -max_total_time="$seconds" -rss_limit_mb=2048
done
