# frozen_string_literal: true

# The suites share one report directory per invocation and use distinct names.
require "simplecov"
require "simplecov_json_formatter"
SimpleCov.start do
  command_name ENV.fetch("RUBY_SUITE", "Unit and shared suites")
  coverage_dir ENV.fetch("RUBY_REPORT_DIR", "coverage")
  formatter SimpleCov::Formatter::JSONFormatter
  cover "udibo-*/lib/**/*.rb"
end
