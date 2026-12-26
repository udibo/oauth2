# frozen_string_literal: true

require_relative "test_helper"

class IdTokenTest < Minitest::Test
  OAuth = Udibo::OAuth2
  BrowserClient = OAuth.const_get(:BrowserClient)
  LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"

  def test_ml_dsa_tokens_verify_only_when_their_level_is_named
    %w[ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |algorithm|
      key = OAuth::SigningKey.generate(algorithm: algorithm)
      id_token = key.sign(identity_claims, type: "JWT").expose

      assert_equal "user", identity_client([key.public_jwk], algorithms: [algorithm]).send(:verify_id, id_token, nil, nil)
      assert_raises(OAuth::TransportError) { identity_client([key.public_jwk]).send(:verify_id, id_token, nil, nil) }

      logout = key.sign(identity_claims.merge("events" => { LOGOUT_EVENT => {} }), type: "logout+jwt").expose

      assert identity_client([key.public_jwk], algorithms: [algorithm]).logout_claims(logout)
      assert_nil identity_client([key.public_jwk]).logout_claims(logout)
    end
  end

  def test_an_akp_key_must_name_the_tokens_ml_dsa_level
    key = OAuth::SigningKey.generate(algorithm: "ML-DSA-44")
    token = key.sign(identity_claims, type: "JWT").expose
    [key.public_jwk.except("alg"), key.public_jwk.merge("alg" => "ML-DSA-65")].each do |jwk|
      verifier = identity_client([jwk], algorithms: %w[ML-DSA-44 ML-DSA-65])

      assert_raises(OAuth::TransportError) { verifier.send(:verify_id, token, nil, nil) }
    end
  end

  def test_id_token_algorithms_are_checked_at_construction
    [[], ["HS256"], ["none"], "ES256", nil].each do |algorithms|
      assert_raises(ArgumentError) { identity_client([], algorithms: algorithms) }
      assert_raises(ArgumentError) do
        OAuth::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "app",
                       id_token_algorithms: algorithms)
      end
    end
  end

  def test_signed_claim_diagnostics
    key = OAuth::SigningKey.generate
    client = identity_client([key.public_jwk])
    [{ "iss" => "https://other.example" }, { "nbf" => 1_800_000_300 }].each do |change|
      claims = identity_claims.merge("exp" => 1_800_000_600).merge(change)
      raw = key.sign(claims, type: "JWT").expose
      error = assert_raises(OAuth::TransportError) { client.send(:verify_id, raw, nil, nil) }
      assert_includes error.message, change.key?("iss") ? "configured issuer" : "clocks"
      refute_includes error.message, "other.example"
    end
  end

  private

  def identity_claims
    { "iss" => "https://issuer.example", "aud" => "app", "sub" => "user", "iat" => 1_800_000_000,
      "exp" => 1_800_000_300 }
  end

  def identity_client(keys, algorithms: %w[ES256 RS256])
    transport = ->(*, **) { OAuth::Response.new(status: 200, body: JSON.generate("keys" => keys)) }
    BrowserClient.new(issuer: "https://issuer.example", client_id: "app", transport: transport,
                      clock: OAuth::Testing::ManualClock.new(now: Time.at(1_800_000_000)),
                      endpoints: { "jwks" => "https://issuer.example/jwks" }, id_token_algorithms: algorithms)
  end
end
