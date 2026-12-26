#!/bin/bash
image=$1
shift
args=()
if [[ $(docker info --format '{{json .SecurityOptions}}') != *rootless* ]]; then
  args+=(--user "$(id -u):$(id -g)" -e HOME=/tmp -e GOPATH=/tmp/go -e CARGO_HOME=/tmp/cargo)
fi
docker run --rm "${args[@]}" -i --network host -v "$PWD/ports:/lab" -w /lab "$image" "$@"
