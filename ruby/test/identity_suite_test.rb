# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/identity"
require "tempfile"
require "yaml"

class IdentitySuiteTest < Minitest::Test
  def test_identity_scenarios
    spec = SharedInputs.spec("identity")
    status = spec.fetch("errors").to_h { |row| row.values_at("code", "status") }

    assert_equal status, Udibo::OAuth2::Identity::Error::STATUS
    declared = YAML.safe_load_file("../conformance/identity-ops.yaml").fetch("ops")

    IdentityHarness::OPS.each { |operation, fields| assert_equal declared.fetch(operation).fetch("args"), fields }

    app = IdentityHarness.new

    log = Tempfile.new("identity-harness")
    log.sync = true
    output = [$stdout, $stderr]
    $stdout = $stderr = log
    passed = system({ "CONFORMANCE_HARNESS_LOG" => log.path }, "node", "../conformance/runner/src/cli.ts",
                    "--identity-target", app.start, "--lang", "ruby")

    assert passed
  ensure
    $stdout, $stderr = output if output
    $stderr.write(File.read(log.path)) if log && !passed
    app&.stop
    log&.close!
  end
end
