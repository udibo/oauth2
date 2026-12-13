# frozen_string_literal: true

require_relative "test_helper"

class CryptoTest < Minitest::Test
  Crypto = Udibo::OAuth2::Crypto
  Secret = Udibo::OAuth2::Secret

  def test_pkce
    data = JSON.parse(File.read("../conformance/vectors/pkce.json"))
    data.fetch("challenges").each do |row|
      assert_equal "S256", row.fetch("method")
      assert_equal row.fetch("challenge"), Crypto.challenge(Secret.new(row.fetch("verifier")))
    end
    data.fetch("verifiers").each do |row|
      assert_equal row.fetch("valid"), Crypto.valid_verifier?(Secret.new(row.fetch("verifier")))
    end
  end

  def test_thumbprints
    JSON.parse(File.read("../conformance/vectors/jwk-thumbprint.json")).fetch("cases").each do |row|
      if row.key?("error")
        assert_raises(ArgumentError) { Crypto.thumbprint(row.fetch("jwk")) }
      else
        assert_equal row.fetch("thumbprint"), Crypto.thumbprint(row.fetch("jwk"))
      end
    end
  end

  def test_seal
    data = JSON.parse(File.read("../conformance/vectors/seal.json"))
    key = Secret.new(data.fetch("secret"))
    sealer = Udibo::OAuth2::Sealer.new(secret: key, info: data.fetch("info"))
    data.fetch("open").each do |row|
      wire = Secret.new(row.fetch("sealed"))
      expected = row.fetch("plaintext")
      if expected.nil?
        assert_nil sealer.open(wire)
      else
        assert_equal expected.b, sealer.open(wire)
        assert_equal expected.b, sealer.open(sealer.seal(expected))
      end
    end
  end
end
