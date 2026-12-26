#!/usr/bin/env bash
# From the repository root. With no destination, verify against a disposable bare repository.
set -euo pipefail
ref=${1:-HEAD}
case "${3:-core}" in
  core) prefix=php ;;
  laravel|symfony) prefix=php/$3 ;;
  *) exit 2 ;;
esac
split=$(git subtree split --prefix="$prefix" "$ref")
test "$(git rev-parse "$ref:$prefix")" = "$(git rev-parse "$split^{tree}")"
if [[ -z ${2:-} ]]; then
  scratch=$(mktemp -d)
  trap 'rm -rf "$scratch"' EXIT
  git init -q --bare "$scratch"
  # A detached auto-maintenance would still be writing here when the trap deletes it.
  git --git-dir="$scratch" config receive.autogc false
  git push "$scratch" "$split:refs/heads/main"
  test "$(git --git-dir="$scratch" rev-parse main)" = "$split"
elif [[ "$ref" =~ ^php/(v[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  git push "$2" "$split:refs/tags/${BASH_REMATCH[1]}"
else
  git push "$2" "$split:refs/heads/main"
fi
