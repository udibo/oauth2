#!/usr/bin/env bash
set -euo pipefail
lang=${1:-typescript}
export INTEROP_MODE=${2:-rotate}
case "$INTEROP_MODE" in
  switch) providers=(udibo kc udibo) ;;
  rotate) providers=(kc op dex hydra) ;;
  *) echo 'Expected switch or rotate' >&2; exit 2 ;;
esac
root=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
pids=()
containers=()
cleanup() {
  for pid in "${pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; done
  for cid in "${containers[@]}"; do
    # Docker sends the signal to PID 1 of this exact container.
    docker stop --timeout 8 "$cid" >/dev/null || true
    docker rm "$cid" >/dev/null || true
  done
  cd /
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
cp -R "$root/." "$work/"
cd "$work"
npm ci --no-audit --no-fund --ignore-scripts
case "$lang" in
  typescript) ;;
  python) python3 -m venv env; env/bin/pip install 'udibo-oauth2==0.11.1' aiohttp ;;
  java)
    mvn -B org.apache.maven.plugins:maven-dependency-plugin:3.9.0:build-classpath -Dmdep.outputFile=cp
    javac -cp "$(cat cp)" Lab.java ;;
  ruby)
    openssl req -x509 -newkey rsa:2048 -nodes -keyout tls.key -out ports/lab.crt -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost'
    bash tool.sh ruby:3.4-slim gem install --install-dir /lab/gems udibo-oauth2 -v 0.10.1 --no-document ;;
  php) bash tool.sh composer:2 composer require --no-interaction --no-plugins --no-scripts udibo/oauth2:0.9.0 udibo/http-error:0.1.1 nyholm/psr7 guzzlehttp/guzzle ;;
  go) bash tool.sh golang:1.26 sh -ec 'cd go; go mod init example.org/lab; go get github.com/udibo/oauth2/go@v0.29.0; go build -o lab main.go' ;;
  rust) bash tool.sh rust:1.100-slim sh -ec 'cd rs; cargo build' ;;
  csharp)
    lang=cs
    mkdir -p ports/cs
    bash tool.sh mcr.microsoft.com/dotnet/sdk:10.0 sh -ec 'cd cs; dotnet new console; dotnet add package Udibo.OAuth2 --version "[0.7.0]"; dotnet add package Udibo.HttpError --version "[0.1.1]"; cp ../lab.cs Program.cs; dotnet build' ;;
  *) echo 'Expected typescript, python, java, ruby, php, go, rust or csharp' >&2; exit 2 ;;
esac
start() {
  cid=$(docker run -d --network host "$@")
  containers+=("$cid")
}
ready() {
  for _ in {1..600}; do
    if curl --max-time 2 -fsS -o /dev/null "$1" 2>/dev/null; then return; fi
    if [[ $2 == local ]]; then
      kill -0 "$local_pid" 2>/dev/null || break
      sleep 1
      continue
    fi
    if [[ $(docker inspect -f '{{.State.Running}}' "$2") != true ]]; then break; fi
    sleep 1
  done
  if [[ $2 != local ]]; then docker logs --tail 12 "$2" >&2; fi
  return 1
}
chmod 644 lab.json dex.yaml
start -v "$work/lab.json:/opt/keycloak/data/import/lab.json:ro" \
  -e JAVA_OPTS_APPEND="-XX:ActiveProcessorCount=2 -XX:TieredStopAtLevel=1" -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=localpass \
  quay.io/keycloak/keycloak:26.8.4 start-dev --http-host=127.0.0.1 --http-port=9101 --import-realm
keycloak=$cid
if [[ $INTEROP_MODE == switch ]]; then
  node_modules/.bin/udibo-oauth2 idp dev --config udibo.json >/dev/null &
  local_pid=$!
  pids+=("$local_pid")
  ready http://127.0.0.1:9104/.well-known/openid-configuration local
else
  start -v "$work:/test:ro" -w /test node:24-bookworm-slim node op.mjs
  export OP_CONTAINER=$cid
  start -e DEX_SESSIONS_ENABLED=true -v "$work/dex.yaml:/lab.yaml:ro" ghcr.io/dexidp/dex:v2.46.1 dex serve /lab.yaml
  dex=$cid
  start -e DSN=memory -e SERVE_PUBLIC_HOST=127.0.0.1 -e SERVE_ADMIN_HOST=127.0.0.1 \
    -e URLS_SELF_ISSUER=http://127.0.0.1:4444/ -e URLS_LOGIN=http://127.0.0.1:9100/login \
    -e URLS_CONSENT=http://127.0.0.1:9100/consent -e URLS_LOGOUT=http://127.0.0.1:9100/logout \
    -e SECRETS_SYSTEM=synthetic-test-key-for-this-machine oryd/hydra:v26.2.0 serve all --dev --sqa-opt-out
  ready http://127.0.0.1:4445/health/ready "$cid"
  curl -fsS -o /dev/null http://127.0.0.1:4445/admin/clients -H 'Content-Type: application/json' -d '{"client_id":"lab","client_secret":"lab-secret","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"openid offline_access email profile","redirect_uris":["http://127.0.0.1:9100/cb"],"post_logout_redirect_uris":["http://127.0.0.1:9100/done"],"token_endpoint_auth_method":"client_secret_basic"}'
  ready http://127.0.0.1:9102/.well-known/openid-configuration "$OP_CONTAINER"
  ready http://127.0.0.1:9103/.well-known/openid-configuration "$dex"
fi
ready http://127.0.0.1:9101/realms/lab/.well-known/openid-configuration "$keycloak"
node --input-type=module -e 'import {rotate} from "./rotate.mjs"; await rotate("mapper")'
if [[ $lang == ruby ]]; then node tls.mjs & pids+=("$!"); fi
node api.mjs & pids+=("$!")
if [[ $lang == typescript ]]; then
  node test.mjs "${providers[@]}"
else
  node run.mjs "$lang" "${providers[@]}"
fi
echo "$lang passed ${providers[*]} in $SECONDS seconds"
