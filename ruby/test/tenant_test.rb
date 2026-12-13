# frozen_string_literal: true

require_relative "test_helper"
require "puma"
require_relative "../conformance/tenant"

class TenantTest < Minitest::Test
  def test_shared_tenant
    fixture = TenantFixture.new
    server = Puma::Server.new(fixture)
    listener = server.add_tcp_listener("127.0.0.1", 0)
    server.run
    env = fixture.environment(listener.local_address.ip_port)

    assert system(env, "../../typescript/node_modules/.bin/vitest", "run", "--config",
                  "tenant-vitest.config.mjs", chdir: "conformance")
  ensure
    server&.stop(true)
    listener&.close
  end
end
