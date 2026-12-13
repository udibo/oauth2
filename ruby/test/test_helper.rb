# frozen_string_literal: true

if ENV["COVERAGE"]
  require "simplecov"
  require "simplecov_json_formatter"
  SimpleCov.start do
    formatter SimpleCov::Formatter::JSONFormatter
    cover "udibo-*/lib/**/*.rb"
  end
end

require "minitest/autorun"
require "yaml"
require "udibo/oauth2"
require "udibo/oauth2/identity"
require "udibo/oauth2/rails"
require "udibo/oauth2/testing"

require_relative "contract_reporter" if ENV["CONTRACT_COVERAGE"]

# Only successful reads by actual test code count toward the shared file inventory.
module SharedInputs
  @loaded = {}

  def self.vector(name)
    load_input("conformance/vectors/#{name}.json") { |path| JSON.parse(File.read(path)) }
  end

  def self.spec(name)
    load_input("spec/#{name}.yaml") { |path| YAML.safe_load_file(path) }
  end

  def self.load_input(path)
    data = yield "../#{path}"
    @loaded[path] = true
    data
  end

  def self.verify!
    expected = File.read("VECTORS.md").scan(/^- Replayed `([^`]+)`$/).flatten
    missing = expected - @loaded.keys
    stale = @loaded.keys - expected
    warn "Ruby shared inputs: #{@loaded.size} loaded"
    abort "Unloaded: #{missing}, unlisted: #{stale}" unless missing.empty? && stale.empty?
  end
end

Minitest.after_run { SharedInputs.verify! } if ENV["CONTRACT_COVERAGE"]
