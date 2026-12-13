# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/client"

class ClientSuiteTest < Minitest::Test
  def test_shared_client
    app = ClientHarness.new
    url = app.start
    args = ["--client-target", url, "--lang", "ruby"]
    args.push("--target", ENV.fetch("CROSS_TARGET")) if ENV["CROSS_TARGET"]

    assert system("node", "../conformance/runner/src/cli.ts", *args)
  ensure
    app&.stop
  end
end
