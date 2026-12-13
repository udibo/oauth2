# frozen_string_literal: true

require "yard"
require "udibo/oauth2"
require "udibo/oauth2/identity"
require "udibo/oauth2/rails"
require "udibo/oauth2/testing"

File.read("EXPORTS.md").scan(/\| `(Udibo::[\w:]+)(?:\.(\w+\??))?` \|$/) do |name, method|
  object = Object.const_get(name)
  object.public_method(method) if method
end
YARD.parse("udibo-*/lib/**/*.rb")
YARD::Registry.all(:module, :class, :method, :constant).each do |item|
  next unless item.visibility == :public
  if item.path.start_with?("Udibo::OAuth2::JwsKey", "Udibo::OAuth2::MemoryDiscoveryCache::Flight", "Udibo::OAuth2::Testing::Contracts::Discovery")
    next
  end

  abort "Undocumented #{item.path}" if item.docstring.empty?
  next unless item.type == :method && !item.is_alias?

  examples = item.tags(:example)
  abort "Missing example #{item.path}" if examples.empty?
  examples.each { |example| TOPLEVEL_BINDING.eval(example.text, item.file, item.line) }
end
Dir["docs/**/*.md", "README.md"].each do |path|
  File.read(path).scan(/^```ruby\n(.*?)^```/m) { |snippet| TOPLEVEL_BINDING.eval(snippet.first) }
end
