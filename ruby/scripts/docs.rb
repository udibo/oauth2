# frozen_string_literal: true

require "yard"
require "udibo/oauth2"
require "udibo/oauth2/cli"
require "udibo/oauth2/identity"
require "udibo/oauth2/rails"
require "udibo/oauth2/testing"
require "udibo/oauth2/testing/dev"

File.read("EXPORTS.md").scan(/\| `(Udibo::[\w:]+)(?:\.(\w+\??))?` \|$/) do |name, method|
  object = Object.const_get(name)
  object.public_method(method) if method
end
YARD.parse("udibo-*/lib/**/*.rb")
YARD::Registry.all(:module, :class, :method, :constant).each do |item|
  next unless item.visibility == :public

  # YARD marks children of private constants public. Walk Ruby's public
  # constant tables so those implementation details stay out of the API.
  owner = Object
  next unless item.path.split(/[.#]/, 2).first.split("::").all? do |part|
    next false unless owner.constants(false).include?(part.to_sym)

    owner = owner.const_get(part, false)
    true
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
