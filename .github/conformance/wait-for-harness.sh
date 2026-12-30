#!/usr/bin/env bash
# Waits up to 30 seconds for each harness to log its URL, then writes every URL
# to the step's outputs. Takes output=log pairs, with logs in $RUNNER_TEMP:
#   wait-for-harness.sh server=harness.log client=client-harness.log
set -euo pipefail

for _ in $(seq 1 150); do
  outputs=()
  for pair in "$@"; do
    url="$(sed -n 's/^Listening on //p' "$RUNNER_TEMP/${pair#*=}" 2> /dev/null || true)"
    if [ -n "$url" ]; then outputs+=("${pair%%=*}=$url"); fi
  done
  if [ "${#outputs[@]}" -eq "$#" ]; then
    printf '%s\n' "${outputs[@]}" >> "$GITHUB_OUTPUT"
    exit 0
  fi
  sleep 0.2
done
for pair in "$@"; do cat "$RUNNER_TEMP/${pair#*=}" || true; done
exit 1
