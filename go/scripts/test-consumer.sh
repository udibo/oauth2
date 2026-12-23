#!/usr/bin/env bash
set -euo pipefail

module_dir=$(cd "$(dirname "$0")/.." && pwd)
consumer_dir=$(mktemp -d)
trap 'rm -rf "$consumer_dir"' EXIT

# Import the candidate exactly as an application would. Only the module under
# test is replaced. Its dependencies must resolve at their published revisions.
cp "$module_dir/example_test.go" "$consumer_dir/"
mkdir "$consumer_dir/bff"
cp "$module_dir/bff/example_test.go" "$consumer_dir/bff/"
cd "$consumer_dir"
export GOWORK=off
go mod init example.org/oauth2-consumer
go mod edit -require=github.com/udibo/oauth2/go@v0.0.0 \
  -replace="github.com/udibo/oauth2/go=$module_dir"
go mod tidy
go test -mod=readonly -count=1 ./...
go mod verify

# Keep router imports in the disposable consumer. The SDK module ignores
# testdata, and the earlier tests continue to run with no router dependencies.
cp -R "$module_dir/docs/testdata/gin" "$module_dir/docs/testdata/echo" .
go mod edit -require=github.com/gin-gonic/gin@v1.12.0 -require=github.com/labstack/echo/v5@v5.5.0
go mod tidy
go test -mod=readonly -count=1 ./gin ./echo
go mod verify
