# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "udibo-oauth2"
  spec.version = File.read(File.join(__dir__, "../VERSION")).strip
  spec.authors = ["Udibo"]
  spec.homepage = "https://github.com/udibo/oauth2"
  spec.summary = "OAuth 2.0 and OpenID Connect for Ruby"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4"
  spec.metadata["rubygems_mfa_required"] = "true"
  spec.bindir = "exe"
  spec.executables = ["udibo-oauth2"]
  spec.files = Dir["exe/*", "lib/**/*.rb", "lib/**/*.json", "sig/**/*.rbs", "LICENSE", "README.md"]
  spec.add_dependency "simpleidn", "~> 0.3.0"
  spec.add_dependency "udibo-http_error", "~> 0.1.0"
end
