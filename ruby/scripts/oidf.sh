#!/usr/bin/env bash
# Stage the built gems and the locked Puma dependencies for the suite container.
set -euo pipefail
site=${1:?Pass an absolute directory}
mkdir -p "$site"
for source in "$(bundle info udibo-http_error --path)" udibo-oauth2 udibo-oauth2-testing; do
  (cd "$source" && gem build ./*.gemspec --output "$site/$(basename ./*.gemspec .gemspec).gem")
done
bundle exec ruby -rfileutils -e '
  names = %w[puma nio4r simpleidn]
  names.each { |name| FileUtils.cp(Gem.loaded_specs.fetch(name).cache_file, ARGV.fetch(0)) }
' "$site"
