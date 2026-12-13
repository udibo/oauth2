#!/usr/bin/env bash
set -euo pipefail
# Check out the source dependency beside oauth2 until the first Packagist release.
target="$(cd ../.. && pwd)/http-error"
if [[ -e "$target" ]]; then echo "Use an empty CI workspace" >&2; exit 1; fi
revision=ddefb56ffad6acc9d5aeaf6909b891c6a8a6b5d6
git init -q "$target"
git -C "$target" fetch -q --depth=1 https://github.com/udibo/http-error.git "$revision"
git -C "$target" checkout -q --detach "$revision"
