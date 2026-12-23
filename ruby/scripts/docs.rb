# frozen_string_literal: true

require_relative "../scripts/instrument" if ENV["RUBY_REPORT_DIR"]
require "yard"
require "rbs"
require "udibo/oauth2"
require "udibo/oauth2/cli"
require "udibo/oauth2/identity"
require "udibo/oauth2/rails"
require "udibo/oauth2/testing"
require "udibo/oauth2/testing/dev"

loader = RBS::EnvironmentLoader.new
Dir["udibo-*/sig"].each { |path| loader.add(path: Pathname(path)) }
environment = RBS::Environment.from_loader(loader)
protocols = (environment.interface_decls.keys + environment.type_alias_decls.keys).map do |name|
  name.to_s.delete_prefix("::")
end

File.read("EXPORTS.md").scan(/\| `(Udibo::[^`]+)`/) do |target|
  name, separator, method = target.first.partition(/[.#]/)
  next if separator.empty? && protocols.include?(name)

  object = Object.const_get(name)
  next if separator.empty?

  separator == "#" ? object.public_instance_method(method) : object.public_method(method)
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
guides = JSON.parse(File.read("../docs/languages.json")).fetch("guides")
index = File.read("llms.txt")
guides.each do |guide|
  path = "docs/#{guide}.md"
  abort "Missing #{path}" unless File.file?(path) && index.include?("(#{path})")
end
samples = File.read("docs/guides/use-udibo.md").scan(/^<!-- sample: ([\w-]+) -->\n```ruby$/).flatten
abort "Incorrect home page samples" unless samples.sort == %w[check-permissions sign-in]

# Keep definitions in scope for later blocks in the same guide only.
def run_guide(path)
  text = File.read(path)
  text.scan(/\]\(([^)#]+)(?:#[^)]*)?\)/).flatten.each do |link|
    next if link.start_with?("https://")

    abort "Broken link in #{path} to #{link}" unless File.exist?(File.expand_path(link, File.dirname(path)))
  end
  context = Module.new
  context.extend(context)
  scope = context.module_eval("binding", __FILE__, __LINE__)
  text.scan(/^```(?:ruby|rb)\n(.*?)^```/m) do |snippet|
    scope.eval(snippet.first, path, text[0...Regexp.last_match.begin(0)].count("\n") + 2)
  end
end

paths = Dir["docs/**/*.md", "README.md", "udibo-*/README.md", "examples/**/*.md", "llms.txt"]
paths.each { |path| run_guide(path) }
puts "Checked #{guides.size} manifest guides, both home page samples and #{paths.size} documentation files"

# Shared operator guides also carry snippets for the other ports.
Dir["../docs/*.md"].each do |path|
  code = File.read(path).scan(/^```(?:ruby|rb)\n(.*?)^```/m).flatten
  next if code.empty?

  env = { "OAUTH_CLIENT_ID" => "notes", "SESSION_SECRET" => SecureRandom.hex(32) }
  code.each do |snippet|
    system(env, RbConfig.ruby, "-e", snippet, exception: true)
  end
end
