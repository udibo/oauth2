# frozen_string_literal: true

require_relative "../scripts/instrument" if ENV["RUBY_REPORT_DIR"]
require "minitest/autorun"
require "udibo/oauth2"

# Exercise the readers against the TypeScript issuer, as in Rust's typescript_server.rs.
# Only test traffic to the configured issuer is routed to the loopback harness.
class TypeScriptTokensTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Client = Data.define(:id)
  ISSUER = "https://issuer.example"
  API = "https://api.example/"
  OTHER = "https://other.example/"

  def setup
    @origin = ENV.fetch("CROSS_TARGET")
    raise ArgumentError unless %r{\Ahttp://127\.0\.0\.1:[0-9]+\z}.match?(@origin)

    @http = OAuth::NetHttpTransport.new(allow_private_network: true)
    @clock = OAuth::Clock.new
    @secrets = %w[jwt opaque].to_h { |name| [name, OAuth::Crypto.random_token] }
    seed = JSON.parse(File.read("../conformance/fixtures/seeds/default.json"))
    seed["issuer"] = ISSUER
    seed["clock"] = @clock.now.to_i
    seed["options"] = { "resource_indicators" => [API, OTHER] }
    seed["clients"] = @secrets.map do |name, secret|
      { "id" => "#{name}-service", "secret" => secret.expose, "grant_types" => ["client_credentials"],
        "token_endpoint_auth_method" => "client_secret_basic", "access_token_format" => name }
    end
    request = OAuth::Request.new(method: "POST", url: "#{@origin}/__conformance/reset",
                                 headers: [%w[content-type application/json]], body: JSON.generate(seed))
    assert_equal 204, @http.call(request).status
    options = { get_client: ->(claims) { Client.new(claims.fetch("client_id")) }, transport: method(:local) }
    @jwt = OAuth::JwksTokenReader.new(issuer: ISSUER, audience: API, clock: @clock, **options)
    @opaque = OAuth::IntrospectionTokenReader.new(introspection_endpoint: "#{ISSUER}/introspect",
                                                  client_id: "opaque-service",
                                                  client_secret: @secrets.fetch("opaque"), **options)
  end

  def local(request, **)
    raise ArgumentError unless request.url.start_with?("#{ISSUER}/")

    wire = OAuth::Request.new(method: request.method, url: request.url.sub(ISSUER, @origin),
                              headers: request.headers, body: request.body)
    @http.call(wire, **)
  end

  def post(name, path, params)
    credentials = OAuth::Basic.encode("#{name}-service", @secrets.fetch(name))
    request = OAuth::Request.new(method: "POST", url: @origin + path,
                                 headers: [["authorization", credentials],
                                           %w[content-type application/x-www-form-urlencoded]],
                                 body: URI.encode_www_form(params))
    response = @http.call(request)
    assert_equal 200, response.status
    response
  end

  def issue(name, scope: "read", resource: API)
    result = post(name, "/token", grant_type: "client_credentials", scope: scope, resource: resource)
    OAuth::Secret.new(JSON.parse(result.body).fetch("access_token"))
  end

  def test_signed_token
    token = @jwt.get_token(issue("jwt").expose)
    assert_equal "jwt-service", token.client.id
    assert_nil token.user
    assert_equal "read", token.scope.to_s
    assert_operator token.access_token_expires_at, :>, @clock.now
  end

  def test_signature
    parts = issue("jwt").expose.split(".")
    claims = JSON.parse(OAuth::Crypto.decode(parts.fetch(1)))
    parts[1] = OAuth::Crypto.base64url(JSON.generate(claims.merge("scope" => "read write")))
    refute @jwt.get_token(parts.join("."))
  end

  def test_audience
    refute @jwt.get_token(issue("jwt", resource: OTHER).expose)
  end

  def test_revocation
    raw = issue("opaque", scope: "read write")
    token = @opaque.get_token(raw.expose)
    assert_equal "opaque-service", token.client.id
    assert_equal "read write", token.scope.to_s
    assert_operator token.access_token_expires_at, :>, @clock.now
    post("opaque", "/revoke", token: raw.expose)
    refute @opaque.get_token(raw.expose)
  end

  def test_combined_reader
    reader = OAuth::CombinedTokenReader.new(jwt: @jwt, introspection: @opaque)
    %w[jwt opaque].each do |name|
      token = reader.get_token(issue(name).expose)
      assert_equal "#{name}-service", token.client.id
    end
    refute reader.get_token("unknown")
  end
end
