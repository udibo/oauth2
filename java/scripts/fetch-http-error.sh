#!/usr/bin/env bash
# Checks out the udibo/http-error revision pinned in http-error.revision into
# build-deps/http-error, which settings.gradle.kts includes as a composite
# build. Run from java/. Re-run after changing the pin.
set -euo pipefail
cd "$(dirname "$0")/.."
revision="$(tr -d '[:space:]' < http-error.revision)"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "http-error.revision must hold a full commit SHA" >&2; exit 1; }
dir=build-deps/http-error
if [[ ! -d "$dir/.git" ]]; then
  mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" remote add origin https://github.com/udibo/http-error.git
fi
if [[ "$(git -C "$dir" rev-parse -q --verify HEAD || true)" != "$revision" ]]; then
  git -C "$dir" fetch -q --depth 1 origin "$revision"
  git -C "$dir" checkout -q --detach "$revision"
fi
echo "udibo/http-error at $revision"
