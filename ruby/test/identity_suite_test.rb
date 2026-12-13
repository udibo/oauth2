# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/identity"
require "yaml"

class IdentitySuiteTest < Minitest::Test
  def test_identity_scenarios
    spec = YAML.safe_load_file("../spec/identity.yaml")
    status = spec.fetch("errors").to_h { |row| row.values_at("code", "status") }

    assert_equal status, Udibo::OAuth2::Identity::Error::STATUS
    declared = YAML.safe_load_file("../conformance/identity-ops.yaml").fetch("ops")

    IdentityHarness::OPS.each { |operation, fields| assert_equal declared.fetch(operation).fetch("args"), fields }

    app = IdentityHarness.new

    assert system("node", "../conformance/runner/src/cli.ts", "--identity-target", app.start, "--lang", "ruby")
  ensure
    app&.stop
  end
end
