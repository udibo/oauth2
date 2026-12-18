# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "udibo-oauth2"
  spec.version = File.read(File.join(__dir__, "../VERSION")).strip
  spec.authors = ["Udibo"]
  spec.homepage = "https://www.udibo.com/docs/oauth2/ruby"
  spec.summary = "OAuth 2.0 and OpenID Connect for Ruby"
  spec.description = "Protect a Rack API, connect an OAuth client or issue tokens. Manage signing keys with the CLI."
  spec.metadata["documentation_uri"] = "https://www.udibo.com/docs/oauth2/ruby/quickstart"
  spec.metadata["source_code_uri"] = "https://github.com/udibo/oauth2/tree/main/ruby/udibo-oauth2"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4"
  spec.metadata["rubygems_mfa_required"] = "true"
  spec.bindir = "exe"
  spec.executables = ["udibo-oauth2"]
  spec.files = Dir["exe/*", "lib/**/*.rb", "lib/**/*.json", "sig/**/*.rbs", "LICENSE", "README.md"]
  spec.add_dependency "simpleidn", "~> 0.3.0"
  spec.add_dependency "udibo-http_error", "~> 0.1.0"
end
