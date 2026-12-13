# frozen_string_literal: true

require_relative "test_helper"

class DpopTest < Minitest::Test
  OAuth = Udibo::OAuth2
  Proof = OAuth::Dpop

  def test_ruby_arguments
    options = { key: OAuth::SigningKey.generate, method: "post", url: "https://issuer.example/token" }

    [nil, Object.new, OAuth::SigningKey.generate(algorithm: "RS256")].each do |key|
      assert_raises(ArgumentError) { Proof.proof(**options, key: key) }
    end
    ["unwrapped", false, OAuth::Secret.new(""), OAuth::Secret::REDACTED].each do |value|
      assert_raises(ArgumentError) { Proof.proof(**options, access_token: value) }
    end
    assert_raises(ArgumentError) { Proof.proof(**options, method: :post) }
    assert_raises(ArgumentError) { Proof.proof(**options, nonce: 123) }
    ["/token", "bad uri", "https://user@example.org/"].each do |url|
      assert_raises(ArgumentError) { Proof.proof(**options, url: url) }
    end
  end

  def test_concurrent_signing_with_one_key_and_injected_clock
    clock = OAuth::Testing::ManualClock.new(now: Time.at(5000))
    key = OAuth::SigningKey.generate
    url = "https://EXAMPLE.org:443?items=1"
    token = OAuth::Secret.new("fixture")
    verifier = OAuth::DpopVerifier.new(clock: clock, replay: OAuth::MemoryDpopReplayStore.new(clock: clock))
    proofs = Array.new(8) do
      Thread.new do
        Proof.proof(key: key, method: "get", url: url, access_token: token, clock: clock)
      end
    end
    proofs.map(&:value).each do |proof|
      assert_equal OAuth::Secret::REDACTED, proof.inspect
      request = OAuth::Request.new(method: "GET", url: url, headers: [["dpop", proof.expose]])

      assert_equal OAuth::Crypto.thumbprint(key.public_jwk), verifier.verify(request, access_token: token)
    end
  end
end
