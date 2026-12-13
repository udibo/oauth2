# frozen_string_literal: true

require_relative "test_helper"

class EndpointTest < Minitest::Test
  Endpoint = Udibo::OAuth2::Rack::Endpoint
  HANDLER = lambda do |request|
    Udibo::OAuth2::Response.new(status: 200, body: request.url)
  end
  ENVIRONMENT = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/authorize", "HTTP_X_FORWARDED_HOST" => "other.example",
                  "rack.url_scheme" => "http" }.freeze

  def test_public_authority
    app = Endpoint.new(HANDLER, origin: "https://issuer.example")
    %w[ISSUER.example issuer.example:443].each do |host|
      status, _, body = app.call(ENVIRONMENT.merge("HTTP_HOST" => host))

      assert_equal 200, status
      assert_equal ["https://issuer.example/authorize"], body
    end
    ipv6 = Endpoint.new(HANDLER, origin: "http://[::1]:4848")

    assert_equal 200, ipv6.call(ENVIRONMENT.merge("HTTP_HOST" => "[::1]:4848")).first
    assert_equal 400, ipv6.call(ENVIRONMENT.merge("HTTP_HOST" => "[::1]")).first
  end

  def test_host_precedes_input
    app = Endpoint.new(HANDLER, origin: "https://issuer.example", max_bytes: 32)
    env = ENVIRONMENT.merge("CONTENT_LENGTH" => "33")

    assert_equal 400, app.call(env).first
    %w[other.example issuer.example:80 issuer.example: issuer.example,issuer.example].each do |host|
      assert_equal 400, app.call(env.merge("HTTP_HOST" => host)).first
    end
    assert_equal 413, app.call(env.merge("HTTP_HOST" => "issuer.example")).first
    assert_equal 400, app.call("HTTP_HOST" => "issuer.example").first
  end

  def test_invalid_configuration
    assert_raises(ArgumentError) { Endpoint.new(HANDLER, origin: "https://issuer.example", max_bytes: 0) }
    assert_raises(ArgumentError) { Endpoint.new(HANDLER, origin: "invalid origin") }
  end
end
