#!/usr/bin/env bash
set -euo pipefail
# Only this subprocess loads the native instrumentation. Use the Ruby
# bundle for the libraries and an independent lock for the compiler tool.
ruzzy=$(BUNDLE_GEMFILE="$PWD/fuzz/Gemfile" bundle info ruzzy --path)
scratch=$(mktemp -d)
for parser in basic_auth form scope jwt dpop redirect_uri passkey phc cookies problem_details; do
  echo "Checking $parser"
  mkdir "$scratch/$parser"
  cp "fuzz/seeds/$parser" "$scratch/$parser/input"
  PARSER="$parser" bundle exec ruby -I"$ruzzy/lib" fuzz/trace.rb "$scratch/$parser" \
    -max_len=4096 -runs="${RUNS:-200}" -seed="${SEED:-42}" -artifact_prefix="$scratch/" -print_final_stats=1
done
