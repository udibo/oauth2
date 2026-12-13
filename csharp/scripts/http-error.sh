#!/usr/bin/env bash
set -euo pipefail
revision=4c747b9a5ee143c2dd601ec3935c6084797ca0d1
root=$PWD
checkout=$(mktemp -d)
git init -q "$checkout"
git -C "$checkout" fetch --depth=1 https://github.com/udibo/http-error.git "$revision"
git -C "$checkout" checkout --detach FETCH_HEAD
cd "$checkout/csharp"
dotnet restore --locked-mode
python3 scripts/release-age.py
dotnet pack --no-restore -c Release -o "$root/.feed" -p:ContinuousIntegrationBuild=true
cd "$root"
python3 scripts/stable-feed.py
