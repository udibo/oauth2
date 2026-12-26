# frozen_string_literal: true

require_relative "test_helper"
require "udibo/oauth2/cli"
require "udibo/oauth2/testing/dev"
require "stringio"

class DevTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Dev = OAuth::Testing::Dev

  def test_help_and_bind_failures
    output = StringIO.new
    errors = StringIO.new
    cli = OAuth::CLI.new(output: output, error: errors)

    assert_equal 0, cli.run(%w[idp dev --help])
    assert_includes output.string, "--unsafe-remote-access"
    command = %w[idp dev]

    [%w[--port -1], %w[--port=65536], %w[--unknown], %w[--hostname 0.0.0.0], %w[--port 0 --port 1],
     %w[--config], %w[--port 0 --issuer https://u:private@example.com]].each do |flags|
      assert_equal 1, cli.run(command + flags)
    end
    refute_includes errors.string, "private"
    assert_raises(JSON::ParserError) { Dev.run(%w[--port 0], env: { "IDP_SIGNING_KEY" => "{" }) }
    assert_raises(ArgumentError) { Dev.run(%w[--port 0], env: { "IDP_SIGNING_KEY" => "null" }) }
    assert_raises(ArgumentError) { Dev.run(%w[--port 0], env: { "IDP_SIGNING_KEY" => "[]" }) }
  end

  def test_default_algorithms
    output = StringIO.new

    Dev.run(%w[--port=0], output: output, env: {}) do
      assert_includes output.string, "ID token algorithms: ES256, RS256 (default ES256,"
    end
  end

  def test_puma_browser_callback
    key = OAuth::SigningKey.generate.private_jwk
    output = StringIO.new
    Dev.run(%w[--port=0 --hostname localhost], output: output, env: { "IDP_SIGNING_KEY" => key.expose }) do |issuer|
      assert_match(%r{\Ahttp://127\.0\.0\.1:\d+\z}, issuer)
      assert_equal "ID token algorithms: ES256 (default ES256, client option idTokenSignedResponseAlg)\n" \
                   "Development only. Listening on #{issuer}\n", output.string
      sender = OAuth::NetHttpTransport.new(allow_private_network: true)
      client = OAuth::DirectClient.new(auth_request_storage: OAuth::MemoryAuthRequestStorage.new,
                                       refresh_token_storage: OAuth::MemoryRefreshTokenStorage.new,
                                       issuer: issuer, client_id: "app", redirect_uri: "http://127.0.0.1:3000/callback",
                                       transport: sender, allow_insecure_endpoints: true)
      url = client.authorize(scope: "openid profile")
      login = sender.call(OAuth::Request.new(method: "GET", url: url))

      assert_equal 200, login.status
      cookie = login.header("set-cookie").split(";").first
      csrf = login.body[/name="csrf" value="([^"]+)"/, 1]
      submit = OAuth::Request.new(method: "POST", url: url,
                                  body: URI.encode_www_form(username: "alice@example.com", password: "password", csrf: csrf),
                                  headers: [["cookie", cookie], ["content-type", "application/x-www-form-urlencoded"]])
      redirect = sender.call(submit)

      assert_equal 302, redirect.status
      assert_equal 403, sender.call(submit).status
      result = client.callback(redirect.header("location"))

      assert_instance_of OAuth::Secret, result.fetch("id_token")
      session = redirect.values("set-cookie").first.split(";").first
      logout = sender.call(OAuth::Request.new(method: "GET", url: "#{issuer}/end_session", headers: [["cookie", session]]))

      assert_includes logout.header("set-cookie"), "Max-Age=0"
      assert_equal 200, logout.status
      assert_includes logout.body, "Signed out"
      bad = sender.call(OAuth::Request.new(method: "POST", url: "#{issuer}/end_session",
                                           headers: [["content-type", "application/x-www-form-urlencoded"]],
                                           body: URI.encode_www_form(post_logout_redirect_uri: "https://other.example/")))

      assert_equal 400, bad.status
      assert_includes bad.body, "Invalid logout request"
      refute_includes bad.body, "other.example"
    end
  end

  def test_oidf_seed_and_host_check
    provider = Dev.const_get(:Provider)
    config = JSON.parse(File.read("../conformance/oidf/idp.json"))
    app = provider.new("https://idp", config, nil, OAuth::Clock.new)

    assert_equal 400, app.call("HTTP_HOST" => "attacker.example").first
    assert_equal 400, app.call("HTTP_HOST" => "idp").first
    post = Rack::MockRequest.env_for("https://idp/authorize", method: "POST", "HTTP_HOST" => "idp",
                                                              "CONTENT_TYPE" => "application/x-www-form-urlencoded",
                                                              input: "client_id=app")

    assert_equal 303, app.call(post).first
    bad = Rack::MockRequest.env_for("https://idp/authorize?client_id=conformance-client&redirect_uri=invalid",
                                    "HTTP_HOST" => "idp")

    assert_equal 400, app.call(bad).first
    assert_raises(ArgumentError) { provider.new("https://idp", config.merge("unknown" => 1), nil, OAuth::Clock.new) }
  end
end
