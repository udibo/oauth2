#!/usr/bin/env bash
set -euo pipefail
dir=$(mktemp -d)
http=$(bundle info udibo-http_error --path)
for source in "$http" udibo-*; do
  (cd "$source" && gem build ./*.gemspec --output "$dir/$(basename ./*.gemspec .gemspec).gem")
done
bundle exec ruby -e '
  dir = ARGV.fetch(0)
  require "fileutils"
  specs = Gem.loaded_specs.values.select { |spec| spec.name.start_with?("udibo-") }
  seen = {}
  until specs.empty?
    spec = specs.pop
    next if seen[spec.name]
    seen[spec.name] = true
    spec.runtime_dependencies.each { |dep| specs << Gem.loaded_specs.fetch(dep.name) }
    FileUtils.cp(spec.cache_file, dir) if File.file?(spec.cache_file)
  end
' "$dir"
cd "$dir"
export GEM_HOME="$dir/gems" GEM_PATH="$dir/gems"
gem install --local --no-document ./udibo-*.gem
ruby -rudibo/oauth2 -rudibo/oauth2/identity -rudibo/oauth2/testing -rudibo/oauth2/rails -e '
  abort unless Udibo::OAuth2::Scope.parse("read").include?("read")
'
