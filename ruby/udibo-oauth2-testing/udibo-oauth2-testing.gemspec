# frozen_string_literal: true

Gem::Specification.new do |spec|
  spec.name = "udibo-oauth2-testing"
  spec.version = File.read(File.join(__dir__, "../VERSION")).strip
  spec.authors = ["Udibo"]
  spec.homepage = "https://github.com/udibo/oauth2"
  spec.summary = "Contract tests and fixtures"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.4"
  spec.metadata["rubygems_mfa_required"] = "true"
  spec.files = Dir["lib/**/*.rb", "sig/**/*.rbs", "LICENSE", "README.md"]
  spec.add_dependency "udibo-oauth2", spec.version.to_s
end
