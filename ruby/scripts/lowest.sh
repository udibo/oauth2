#!/usr/bin/env bash
set -euo pipefail

# Keep dev dependencies and the unreleased HTTP gem on the reviewed lock.
manifest=$(mktemp ./Gemfile.minimum.XXXXXXXX)
trap 'rm -f "$manifest" "$manifest.lock"' EXIT
cp Gemfile.lock "$manifest.lock"
cat >"$manifest" <<'RUBY'
eval_gemfile "Gemfile"
Dir["udibo-*/*.gemspec"].each do |file|
  Gem::Specification.load(file).runtime_dependencies.each do |dep|
    next if %w[udibo-oauth2 udibo-http_error].include?(dep.name)

    floor = dep.requirement.requirements.filter_map do |op, version|
      version if %w[= >= ~>].include?(op)
    end.max
    raise "Specify a minimum version for #{dep.name}" unless floor && dep.requirement.satisfied_by?(floor)

    gem dep.name, "= #{floor}"
  end
end
RUBY
export BUNDLE_GEMFILE="$manifest"
BUNDLE_FROZEN=false bundle install
export BUNDLE_FROZEN=true
bundle exec ruby scripts/licenses.rb
bundle exec ruby test/uri_test.rb
bash scripts/consumer.sh
