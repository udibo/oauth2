# frozen_string_literal: true

require_relative "test_helper"

class ExternalStateTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity

  def test_json_storage_rejects_implicit_ruby_conversions
    flow = Identity::ExternalAuthFlow.new(provider: "github", client_id: "app")
    input = flow.start(redirect_uri: "https://app.example/callback").fetch(:transient)
    stored = flow.stored_transient(input)

    assert_raises(ArgumentError) { flow.stored_transient(input.to_json) }
    assert_raises(ArgumentError) { flow.restore_transient(stored.transform_keys(&:to_sym)) }
    assert_raises(ArgumentError) { flow.restore_transient(stored.merge("codeVerifier" => input)) }
    assert_raises(Identity::ExternalError) do
      flow.restore_transient(stored.merge("codeVerifier" => OAuth::Secret::REDACTED))
    end

    restored = flow.restore_transient(JSON.parse(JSON.generate(stored)))

    assert_equal OAuth::Secret::REDACTED, restored.inspect
    assert input.matches?(restored.expose)
  end
end

class ExternalProviderTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Identity = OAuth::Identity
  class Adapter
    def id = "custom"
    def default_scopes = ["profile"]
    def uses_nonce? = true
    def uses_pkce? = true
    def authorization_endpoint = "https://issuer.example/authorize"

    def fetch_profile(code:, nonce:, code_verifier:, **)
      raise TypeError unless [code, nonce, code_verifier].all?(OAuth::Secret)

      { "subject" => "person" }
    end
  end

  def test_provider_protocol
    adapter = Adapter.new
    flow = Identity::ExternalAuthFlow.new(provider: adapter, client_id: "app", issuer: "https://issuer.example",
                                          require_iss: true)
    attempt = flow.start(redirect_uri: "https://app.example/callback")
    query = URI.decode_www_form(URI.parse(attempt.fetch(:url).expose).query).to_h
    params = { "state" => query.fetch("state"), "code" => "example", "iss" => "https://issuer.example" }
    profile = flow.finish(transient: attempt.fetch(:transient), params: params)

    assert_equal "person", profile.fetch(:subject)
    assert_equal "custom", profile.fetch(:provider)
    assert_raises(Identity::ExternalError) do
      Identity::ExternalAuthFlow.new(provider: adapter, client_id: "app", require_iss: true)
    end
    adapter.define_singleton_method(:uses_nonce?) { "false" }

    assert_raises(Identity::ExternalError) { Identity::ExternalAuthFlow.new(provider: adapter, client_id: "app") }
  end

  def test_refuses_a_client_secret_method_the_provider_cannot_send
    { "oidc" => "none", "oauth2" => "private_key_jwt", "google" => "client_secret_post" }.each do |provider, method|
      error = assert_raises(Identity::ExternalError) do
        Identity::ExternalAuthFlow.new(provider: provider, client_id: "app", client_secret: OAuth::Secret.new("secret"),
                                       token_endpoint_auth_method: method, issuer: "https://issuer.example",
                                       authorization_endpoint: "https://issuer.example/authorize",
                                       token_endpoint: "https://issuer.example/token", profile_mapper: ->(**) {})
      end
      assert_equal "configuration", error.code, provider
    end
  end
end
