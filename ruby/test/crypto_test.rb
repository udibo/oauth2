# frozen_string_literal: true

require_relative "test_helper"

class CryptoTest < Minitest::Test
  Crypto = Udibo::OAuth2::Crypto
  Secret = Udibo::OAuth2::Secret

  def test_pkce
    data = SharedInputs.vector("pkce")
    data.fetch("challenges").each do |row|
      assert_equal "S256", row.fetch("method")
      verifier = Secret.new(row.fetch("verifier"))

      assert_equal row.fetch("challenge"), Crypto.challenge(verifier)
      assert Crypto.verify_challenge?(verifier, row.fetch("challenge"), method: row.fetch("method"))
    end
    data.fetch("verifiers").each do |row|
      assert_equal row.fetch("valid"), Crypto.valid_verifier?(Secret.new(row.fetch("verifier")))
    end
  end

  def test_callable_configuration
    assert_raises(ArgumentError) { Crypto.random_token(bytes: 0) }
    assert_equal Crypto.method(:challenge), Crypto.challenge_method("S256")
    assert_nil Crypto.challenge_method("plain")
    assert_nil Crypto.challenge_method("custom", methods: { "custom" => 3 })
    handler = Crypto.method(:challenge)

    assert_same handler, Crypto.challenge_method("custom", methods: { "custom" => handler })
  end

  def test_thumbprints
    SharedInputs.vector("jwk-thumbprint").fetch("cases").each do |row|
      if row.key?("error")
        assert_raises(ArgumentError) { Crypto.thumbprint(row.fetch("jwk")) }
      else
        assert_equal row.fetch("thumbprint"), Crypto.thumbprint(row.fetch("jwk"))
      end
    end
  end

  def test_seal
    data = SharedInputs.vector("seal")
    key = Secret.new(data.fetch("secret"))
    sealer = Udibo::OAuth2::Sealer.new(secret: key, info: data.fetch("info"))
    data.fetch("open").each do |row|
      wire = Secret.new(row.fetch("sealed"))
      expected = row.fetch("plaintext")
      if expected.nil?
        assert_nil sealer.open(wire)
        assert_nil sealer.open_json(wire)
      else
        if expected.start_with?("{")
          assert_equal JSON.parse(expected), sealer.open_json(wire)
        else
          assert_nil sealer.open_json(wire)
        end

        assert_equal expected.b, sealer.open(wire)
        assert_equal expected.b, sealer.open(sealer.seal(expected))
      end
    end
  end
end
