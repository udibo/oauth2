#!/usr/bin/env bash
set -euo pipefail
mkdir -p coverage
RUBY_REPORT_DIR=$(mktemp -d coverage/run.XXXXXXXX)
export RUBY_REPORT_DIR
CONTRACT_COVERAGE=1 COVERAGE=1 bundle exec rake
if [[ ${1:-} == --cross ]]; then
  RUBY_SUITE="TypeScript tokens" bash scripts/client-cross.sh
fi
RUBY_SUITE="Documentation" bundle exec ruby scripts/docs.rb
ruby -rjson -e '
  suites = JSON.parse(File.read(File.join(ENV.fetch("RUBY_REPORT_DIR"), ".resultset.json")))
  expected = ["Unit and shared suites", "Documentation"]
  expected << "TypeScript tokens" if ARGV.include?("--cross")
  missing = expected - suites.keys
  abort "Missing coverage reports for #{missing.join(", ")}" unless missing.empty?
' -- "$@"
cp "$RUBY_REPORT_DIR/coverage.json" coverage/coverage.json
