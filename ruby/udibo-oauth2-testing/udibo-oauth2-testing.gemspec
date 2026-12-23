# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "udibo-oauth2-testing"
  spec.version = File.read(File.join(__dir__, "../VERSION")).strip
  spec.authors = ["Udibo"]
  spec.homepage = "https://www.udibo.com/docs/oauth2/ruby"
  spec.summary = "OAuth 2.0 and OpenID Connect test fixtures for Ruby"
  spec.description = "Run store contracts in Minitest or RSpec, simulate sign-in and advance a test clock without sleeping."
  spec.metadata["documentation_uri"] = "https://www.udibo.com/docs/oauth2/ruby/guides/testing"
  spec.metadata["source_code_uri"] = "https://github.com/udibo/oauth2/tree/main/ruby/udibo-oauth2-testing"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4"
  spec.metadata["rubygems_mfa_required"] = "true"
  spec.files = Dir["lib/**/*.rb", "sig/**/*.rbs", "LICENSE", "README.md"]
  spec.add_dependency "udibo-oauth2", spec.version.to_s
end
