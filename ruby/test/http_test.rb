# frozen_string_literal: true

require_relative "test_helper"
require "rack/mock"

class HttpTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Adapter = OAuth::Rack

  def test_uri_decoder_accepts_literal_utf8_and_existing_escapes
    parser = OAuth.const_get(:HttpBoundary)
    mixed = "resource=caf\u00e9&resource=%E2%82%AC&name=a+b%2Bc"
    values = parser.parameters(mixed.b)

    assert_equal ["caf\u00e9", "\u20ac"], values.fetch("resource")
    assert_equal "a b+c", values.fetch("name")
    assert_raises(OAuth::Error) { parser.parameters("name=\xff".b) }
  end

  def test_request
    env = Rack::MockRequest.env_for("/path?secret=123", method: "POST", input: "123", "HTTP_AUTHORIZATION" => "hidden")
    request = Adapter.request(env, origin: "https://issuer.example", max_bytes: 3)

    assert_equal "https://issuer.example/path?secret=123", request.url
    assert_equal "hidden", request.header("Authorization")
    assert_equal "123", request.body
    assert_same env, request.extensions["rack.env"]
    assert_predicate request.body, :frozen?
    assert_predicate request, :frozen?
    refute_includes request.inspect, "hidden"
    refute_includes request.inspect, "123"
  end

  def test_length
    env = Rack::MockRequest.env_for("/", method: "POST", input: "1234")
    options = { origin: "https://issuer.example", max_bytes: 3 }
    assert_raises(OAuth::BodyTooLarge) { Adapter.request(env, **options) }
    env.delete("CONTENT_LENGTH")
    assert_raises(OAuth::BodyTooLarge) { Adapter.request(env, **options) }
    env["CONTENT_LENGTH"] = "2"
    assert_raises(ArgumentError) { Adapter.request(env, **options) }
    env["CONTENT_LENGTH"] = "-1"
    assert_raises(ArgumentError) { Adapter.request(env, **options) }
    assert_raises(ArgumentError) { Adapter.request(env, **options, max_bytes: 0) }
  end

  def test_repeated_fields
    values = ["a=1; Expires=Wed, 21 Oct 2037 07:28:00 GMT", "a=2"]
    fields = values.map { |v| ["Set-Cookie", v] }
    response = OAuth::Response.new(status: 200, headers: fields + [["Content-Type", "text/plain"]], body: "ok")

    assert_equal [200, { "set-cookie" => values, "content-type" => "text/plain" }, ["ok"]], Adapter.response(response)
    assert_equal values, response.values("SET-cookie")
    assert_raises(FrozenError) { response.headers.first.last.clear }
    assert_equal [204, {}, []], Adapter.response(OAuth::Response.new(status: 204))
    assert_raises(ArgumentError) { OAuth::Response.new(status: 99) }
    assert_raises(ArgumentError) { OAuth::Response.new(status: 200, headers: [["name", "x\r\nBad: injected"]]) }
    assert_raises(ArgumentError) { OAuth::Request.new(method: "GET", url: "bad url") }
  end
end
