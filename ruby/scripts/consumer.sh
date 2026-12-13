#!/usr/bin/env bash
set -euo pipefail
dir=$(mktemp -d)
cp -R examples "$dir/"
http=$(bundle info udibo-http_error --path)
if [[ -n ${1:-} ]]; then
  for package in udibo-*; do
    cp "$1/$package-$(cat VERSION).gem" "$dir/$package.gem"
  done
else
  for source in udibo-*; do
    (cd "$source" && gem build ./*.gemspec --output "$dir/$(basename ./*.gemspec .gemspec).gem")
  done
fi
# A git checkout includes its gemspec. A registry install supplies a cached archive.
if [[ -f "$http/udibo-http_error.gemspec" ]]; then
  (cd "$http" && gem build udibo-http_error.gemspec --output "$dir/udibo-http_error.gem")
else
  archive=$(bundle exec ruby -e 'print Gem.loaded_specs.fetch("udibo-http_error").cache_file')
  cp "$archive" "$dir/udibo-http_error.gem"
fi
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
    next if spec.name.start_with?("udibo-")
    FileUtils.cp(spec.cache_file, dir) if File.file?(spec.cache_file)
  end
' "$dir"
host_paths=$(bundle exec ruby -e 'print Gem.path.join(File::PATH_SEPARATOR)')
cd "$dir"
export GEM_HOME="$dir/gems" GEM_PATH="$dir/gems"
gem install --local --no-document ./udibo-*.gem
"$GEM_HOME/bin/udibo-oauth2" --version
"$GEM_HOME/bin/udibo-oauth2" idp dev --help
ruby -rudibo/oauth2 -rudibo/oauth2/identity -rudibo/oauth2/testing -e '
  abort unless Udibo::OAuth2::Scope.parse("read").include?("read")
'

ruby -e '
  begin
    require "udibo/oauth2/rails"
    abort "Rails unexpectedly loaded without host gems"
  rescue LoadError => e
    abort unless e.message.include?("Install railties and actionpack")
  end
'
GEM_PATH="$GEM_HOME:$host_paths" ruby -rudibo/oauth2/rails -e '
  abort unless Udibo::OAuth2::Rails::Railtie < Rails::Railtie
  abort unless Gem.loaded_specs.fetch("udibo-oauth2-rails").full_gem_path.start_with?(ENV.fetch("GEM_HOME"))
'
GEM_PATH="$GEM_HOME:$host_paths" ruby examples/test.rb
