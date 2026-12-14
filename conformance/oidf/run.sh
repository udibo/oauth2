#!/usr/bin/env bash
# Runs the OpenID Foundation conformance suite's Basic and Config OP plans,
# and with pkce-optional the RP-Initiated Logout OP plan,
# against `idp dev`. Usage and the recorded results: conformance/oidf/README.md.
#   conformance/oidf/run.sh <work-dir> [default|pkce-optional] [typescript|rust|go|java|python|ruby|php|csharp]
# `default` runs idp.json as written; `pkce-optional` runs it with
# "requirePKCE": false, checked against expected-failures-pkce-optional.json.
# `typescript` (the default) runs the package's `idp dev`; `rust` runs the
# Rust binary from rust/target/release (`cargo build --release -p
# udibo-oauth2-cli`). Go runs the default profile using GO_BIN_DIR/udibo-oauth2.
# `java` runs the CLI that `./gradlew :cli:installDist` installs under
# java/cli/build/install/udibo-oauth2 (JAVA_CLI_DIR overrides it).
# `python` installs the locked python/ package and its dependencies for
# Linux into <work-dir>/python-site with uv, and runs `idp dev` from there.
# Ruby stages local gems in the work directory and installs them offline.
# Needs Docker with Compose, python3, openssl, git and a built provider.
# Exits non-zero when a result differs from expected-failures.json or
# expected-skips.json.
set -euo pipefail

SUITE_REPOSITORY=https://gitlab.com/openid/conformance-suite.git
SUITE_REVISION=246b2c14b8562012b02d0ac462d667fe49e1a937 # release-v5.3.5
SUITE_URL=https://localhost.emobix.co.uk:8443/
PLANS=(
  "oidcc-config-certification-test-plan"
  "oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]"
)

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mkdir -p "${1:?usage: run.sh <work-dir> [default|pkce-optional]}" && cd "$1" && pwd)"
PROFILE="${2:-default}"
LANGUAGE="${3:-typescript}"
case "$PROFILE" in
  default) EXPECTED_FAILURES="$HERE/expected-failures.json" ;;
  pkce-optional) EXPECTED_FAILURES="$HERE/expected-failures-pkce-optional.json" ;;
  *) echo "Unknown profile: $PROFILE" >&2; exit 2 ;;
esac
# The logout plan signs in through the code flow, which sends no PKCE challenge.
if [[ "$PROFILE" == pkce-optional ]]; then
  PLANS+=("oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]")
fi
RESULTS="$WORK/results"
export TLS_DIR="$WORK/tls" IDP_CONFIG_DIR="$WORK/idp" COMPOSE_PROFILES="$LANGUAGE"

case "$LANGUAGE" in
  typescript)
    test -f "$HERE/../../typescript/dist/cli/bin.js" || { echo "Run pnpm build first" >&2; exit 2; } ;;
  rust)
    test -x "${RUST_BIN_DIR:-$HERE/../../rust/target/release}/udibo-oauth2" ||
      { echo "Run cargo build --release -p udibo-oauth2-cli first" >&2; exit 2; } ;;
  go)
    test -x "${GO_BIN_DIR:-$HERE/../../go/bin}/udibo-oauth2" ||
      { echo "Build the Go CLI first (see conformance/oidf/README.md)" >&2; exit 2; } ;;
  java)
    test -x "${JAVA_CLI_DIR:-$HERE/../../java/cli/build/install/udibo-oauth2}/bin/udibo-oauth2" ||
      { echo "Run ./gradlew :cli:installDist in java/ first" >&2; exit 2; } ;;
  php)
    export PHP_DIR="${PHP_DIR:-$HERE/../../php}"
    test -f "$PHP_DIR/vendor/autoload.php" || { echo "Run composer install in php/ first" >&2; exit 2; }
    # Keep both PHP profiles explicit when updating the pinned suite.
    EXPECTED_FAILURES="$HERE/php/$(basename "$EXPECTED_FAILURES")" ;;
  csharp)
    test -f "${CSHARP_CLI_DIR:-$HERE/../../csharp/src/Udibo.OAuth2.Cli/bin/Release/net10.0/publish}/Udibo.OAuth2.Cli.dll" ||
      { echo "Publish the C# CLI first (see conformance/oidf/README.md)" >&2; exit 2; } ;;
  ruby)
    export RUBY_SITE_DIR
    RUBY_SITE_DIR="$(mktemp -d "$WORK/ruby-site.XXXXXXXX")"
    (cd "$HERE/../../ruby" && bash scripts/oidf.sh "$RUBY_SITE_DIR") ;;
  python)
    command -v uv >/dev/null || { echo "Install uv first" >&2; exit 2; }
    export PYTHON_SITE_DIR="$WORK/python-site"
    rm -rf "$PYTHON_SITE_DIR"
    (
      cd "$HERE/../../python"
      uv export --frozen --no-dev --no-emit-project --no-hashes -o "$WORK/python-requirements.txt" >/dev/null
      # The image's Python and libc, whatever the host runs.
      uv pip install -q --target "$PYTHON_SITE_DIR" --python-version 3.13 \
        --python-platform "$(uname -m)-manylinux_2_28" \
        -r "$WORK/python-requirements.txt" --no-deps .
    ) ;;
  *) echo "Unknown language: $LANGUAGE" >&2; exit 2 ;;
esac

if [[ ! -d "$WORK/suite/.git" ]]; then
  git init -q "$WORK/suite"
  git -C "$WORK/suite" fetch -q --depth 1 "$SUITE_REPOSITORY" "$SUITE_REVISION"
  git -C "$WORK/suite" checkout -q FETCH_HEAD
fi
test "$(git -C "$WORK/suite" rev-parse HEAD)" = "$SUITE_REVISION"

python3 -m venv "$WORK/venv"
"$WORK/venv/bin/pip" install -q --require-hashes -r "$HERE/requirements.txt"

mkdir -p "$TLS_DIR" "$IDP_CONFIG_DIR" "$RESULTS"
python3 - "$HERE/idp.json" "$IDP_CONFIG_DIR/idp.json" "$PROFILE" <<'PY'
import json, sys
config = json.load(open(sys.argv[1]))
if sys.argv[3] == "pkce-optional":
    config["requirePKCE"] = False
json.dump(config, open(sys.argv[2], "w"), indent=2)
PY
openssl req -x509 -nodes -days 1 -newkey rsa:2048 -subj "/CN=idp" \
  -addext "subjectAltName=DNS:idp" \
  -keyout "$TLS_DIR/idp.key" -out "$TLS_DIR/idp.crt" 2>/dev/null
chmod 644 "$TLS_DIR/idp.key"

compose() { docker compose -f "$HERE/compose.yml" "$@"; }
trap 'compose logs --no-color >"$RESULTS/compose.log" 2>&1 || true; compose down -v >/dev/null 2>&1 || true' EXIT
compose up -d --quiet-pull

for _ in $(seq 1 60); do
  curl -fsk "${SUITE_URL}api/server" >/dev/null 2>&1 && break
  sleep 5
done
curl -fsk "${SUITE_URL}api/server"
echo

args=()
for plan in "${PLANS[@]}"; do args+=("$plan" "$HERE/suite-config.json"); done
cd "$WORK/suite/scripts"
CONFORMANCE_SERVER="$SUITE_URL" \
  CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/ \
  CONFORMANCE_DEV_MODE=1 \
  CONFORMANCE_MAX_CONSECUTIVE_FAILURES=100 \
  "$WORK/venv/bin/python3" run-test-plan.py \
  --no-parallel \
  --verbose \
  --export-dir "$RESULTS" \
  --expected-failures-file "$EXPECTED_FAILURES" \
  --expected-skips-file "$HERE/expected-skips.json" \
  "${args[@]}" 2>&1 | tee "$RESULTS/run.log"
