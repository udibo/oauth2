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
    env = { "CONFORMANCE_IDENTITY_TARGET" => app.start, "CONFORMANCE_LANG" => "ruby" }
    # Run every scenario in the implemented areas, including future additions.
    areas = %w[passkeys lockout rate_limit canonical service migration floor defaults mfa mail signin_link signin_code]
    filter = "identity\\.(#{areas.join('|')})\\.|answers 400|answers exactly the error codes"

    assert system(env, "node", "node_modules/vitest/vitest.mjs", "run", "--project", "identity", "-t", filter,
                  chdir: "../conformance/runner")
  ensure
    app&.stop
  end
end
