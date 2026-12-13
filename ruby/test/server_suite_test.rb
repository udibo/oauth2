# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/server"

class ServerSuiteTest < Minitest::Test
  def test_shared_server
    app = ServerHarness.new
    url = app.start

    assert system("node", "../conformance/runner/src/cli.ts", "--target", url, "--lang", "ruby")
  ensure
    app&.stop
  end
end
