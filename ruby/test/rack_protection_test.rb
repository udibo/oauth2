# frozen_string_literal: true

require_relative "test_helper"
require "rack/mock"

class RackProtectionTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Guard = OAuth::Rack::Protection
  ORIGIN = "https://api.example"

  def setup
    client = Data.define(:id).new("app")
    token = OAuth::Token.new(access_token: OAuth::Secret.new("example"), client: client,
                             scope: OAuth::Scope.parse("all"))
    reader = Object.new
    reader.define_singleton_method(:get_token) { |value| token if token.access_token.matches?(value) }
    @api = OAuth::ResourceServer.new(token_reader: reader,
                                     scope_satisfied: lambda { |granted, required|
                                       granted.include?("all") && required.include?("read")
                                     })
  end

  def test_resource_server_resolves_once_and_never_falls_back
    calls = []
    handler = OAuth::ResourceServer.resolve do |req|
      calls << req
      @api
    end
    request = OAuth::Request.new(method: "GET", url: ORIGIN, headers: [["authorization", "Bearer example"]])
    response = handler.protect(request, required_scope: OAuth::Scope.parse("read")) { OAuth::Response.new(status: 204) }

    assert_equal 204, response.status
    assert_equal [request], calls
    assert_equal "app", handler.authenticate(request).client.id
    assert_raises(ArgumentError) { OAuth::ResourceServer.resolve }
    missing = OAuth::ResourceServer.resolve { nil }

    assert_equal 500, missing.protect(request) { flunk }.status
    assert_raises(OAuth::Error) { missing.authenticate(request) }
    failed = OAuth::ResourceServer.resolve { raise IOError }

    assert_equal 500, failed.protect(request) { flunk }.status
  end

  def test_unrewindable_rack_input_and_downstream_stream
    downstream = Enumerator.new { |stream| stream << "ok" }
    app = lambda do |env|
      assert_equal "app", env.fetch(Guard::TOKEN).client.id
      assert_equal "payload", env.fetch("rack.input").read
      [200, {}, downstream]
    end
    input = Object.new
    bytes = StringIO.new("payload")
    input.define_singleton_method(:read) { |length| bytes.read(length) }
    guard = Guard.new(app, server: @api, origin: ORIGIN, scope: "read")
    env = Rack::MockRequest.env_for("/", "HTTP_AUTHORIZATION" => "Bearer example")
    env["rack.input"] = input
    env["CONTENT_LENGTH"] = "7"

    assert_same downstream, guard.call(env).last
    env.delete("HTTP_AUTHORIZATION")

    assert_equal 401, guard.call(env).first
    refute env.key?(Guard::TOKEN)
  end

  def test_invalid_middleware_configuration
    ["/", "https://bad[", "https://api.example/test"].each do |origin|
      assert_raises(ArgumentError) { Guard.new(->(_) {}, server: @api, origin: origin) }
    end
    assert_raises(ArgumentError) { Guard.new(->(_) {}, server: @api, origin: ORIGIN, max_bytes: 0) }
  end
end
