# frozen_string_literal: true

require_relative "test_helper"
require "yaml"
require_relative "../conformance/bff"

class BffSuiteTest < Minitest::Test
  def test_shared_bff
    spec = YAML.safe_load_file("../spec/bff.yaml")
    config = Udibo::OAuth2::Bff.const_get(:CONFIG)

    assert_equal spec.fetch("defaults").to_h { |row| row.values_at("name", "value") }, config
    scenarios = Dir["../conformance/bff-scenarios/*.yaml"].flat_map do |file|
      YAML.safe_load_file(file, aliases: true).fetch("scenarios").map { |row| row.fetch("id") }
    end
    (spec.fetch("defaults") + spec.fetch("rules")).each do |rule|
      ids = rule.fetch("checked_by")

      refute_empty ids
      assert_empty ids - scenarios
    end
    app = BffHarness.new
    url = app.start

    assert system("node", "../conformance/runner/src/cli.ts", "--bff-target", url, "--lang", "ruby")
  ensure
    app&.stop
  end
end
