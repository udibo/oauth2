#!/usr/bin/env bash
# Stage the local gems and locked dependencies for the suite container.
set -euo pipefail
site=${1:?Pass an absolute directory}
mkdir -p "$site"
for source in udibo-oauth2 udibo-oauth2-testing; do
  (cd "$source" && gem build ./*.gemspec --output "$site/$(basename ./*.gemspec .gemspec).gem")
done
bundle exec ruby -rfileutils -e '
  site = ARGV.fetch(0)
  %w[puma nio4r simpleidn].each { |name| FileUtils.cp(Gem.loaded_specs.fetch(name).cache_file, site) }
  # The container installs this archive by its unversioned filename.
  FileUtils.cp(Gem.loaded_specs.fetch("udibo-http_error").cache_file, File.join(site, "udibo-http_error.gem"))
' "$site"
