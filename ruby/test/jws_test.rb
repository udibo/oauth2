# frozen_string_literal: true

require_relative "test_helper"

class JwsTest < Minitest::Test
  OAuth = Udibo::OAuth2
  DATA = JSON.parse(File.read("../conformance/vectors/jws.json"))
  PRIVATE = %w[d p q dp dq qi].freeze

  def test_sign
    DATA.fetch("sign").each do |row|
      key = DATA.fetch("keys").fetch(row.fetch("key"))
      token = OAuth::Jwt.sign(row.fetch("payload"), key: OAuth::Secret.new(JSON.generate(key)),
                                                    algorithm: key.fetch("alg"), type: row.fetch("header").fetch("typ"))

      assert token.matches?(row.fetch("token"))
    end
  end

  def test_openssl_ec_private_key
    jwk = DATA.fetch("keys").fetch("es256-a")
    key = OAuth::Secret.new(JSON.generate(jwk))
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    token = OAuth::Jwt.sign({ "exp" => 10 }, key: key, algorithm: "ES256")
    options = { algorithm: "ES256", clock: clock }

    assert_equal({ "exp" => 10 }, OAuth::Jwt.verify(token.expose, key: jwk.except(*PRIVATE), **options))
    assert_nil OAuth::Jwt.verify(token.expose, key: jwk, **options)
    assert_nil OAuth::Jwt.verify(token.expose, key: jwk.except(*PRIVATE).merge("key_ops" => ["sign"]), **options)
    assert_nil OAuth::Jwt.verify(token.expose, key: jwk.except(*PRIVATE, "x"), **options)
    assert_raises(ArgumentError) { OAuth::Jwt.sign({}, key: key, algorithm: "none") }
  end

  def test_openssl_algorithms
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    %w[ES256 RS256 ML-DSA-44 ML-DSA-65 ML-DSA-87].each do |algorithm|
      begin
        OpenSSL::PKey.generate_key(algorithm) if algorithm.start_with?("ML-")
      rescue OpenSSL::OpenSSLError
        assert_raises(ArgumentError) { OAuth::SigningKey.generate(algorithm: algorithm) }
        next
      end
      signer = OAuth::SigningKey.generate(algorithm: algorithm)
      token = signer.sign({ "exp" => 123 })
      public_key = signer.public_jwk

      assert_empty public_key.keys & (PRIVATE + ["priv"])
      assert_equal({ "exp" => 123 }, OAuth::Jwt.verify(token.expose, key: public_key, algorithm: algorithm, clock: clock))
      assert_equal public_key, OAuth::SigningKey.new(signer.private_jwk).public_jwk
    end
    assert_raises(ArgumentError) { OAuth::SigningKey.generate(algorithm: "none") }
    assert_raises(ArgumentError) { OAuth::SigningKey.new(OAuth::Secret.new("{")) }
  end

  def test_openssl_rsa_pss_verification
    clock = OAuth::Testing::ManualClock.new(now: Time.at(0))
    rsa = OpenSSL::PKey::RSA.generate(2048)
    public_key = { "kty" => "RSA", "e" => OAuth::Crypto.base64url(rsa.e.to_s(2)),
                   "n" => OAuth::Crypto.base64url(rsa.n.to_s(2)) }
    %w[PS256 PS384 PS512 RS384 RS512].each do |algorithm|
      header = { "alg" => algorithm, "typ" => "at+jwt" }
      payload = { "iss" => "example", "aud" => "api", "sub" => "user", "iat" => 0,
                  "exp" => 600, "client_id" => "client", "jti" => "test" }
      data = [header, payload].map { |part| OAuth::Crypto.base64url(JSON.generate(part)) }.join(".")
      digest = "SHA#{algorithm[-3, 3]}"
      signature = if algorithm.start_with?("PS")
                    rsa.sign_pss(digest, data, salt_length: :digest, mgf1_hash: digest)
                  else
                    rsa.sign(digest, data)
                  end
      token = "#{data}.#{OAuth::Crypto.base64url(signature)}"
      claims = OAuth::Jwt.access_claims(token, key: public_key, algorithm: algorithm, clock: clock,
                                               issuer: "example", audience: "api")

      assert_equal payload, claims
    end
  end

  def test_verify
    clock = OAuth::Testing::ManualClock.new(now: Time.at(DATA.fetch("now")))
    DATA.fetch("verify").each do |row|
      key = DATA.fetch("keys").fetch(row.fetch("key")).except(*PRIVATE)
      options = { key: key, algorithm: key.fetch("alg"), clock: clock }
      jwt = row.fetch("token")

      assert_equal row.fetch("signature_valid"), !OAuth::Jwt.verify(jwt, **options).nil?, row.fetch("name")
      claims = OAuth::Jwt.access_claims(jwt, **options, issuer: DATA.fetch("issuer"), audience: DATA.fetch("audience"))

      assert_equal row.fetch("accepted"), !claims.nil?, row.fetch("name")
    end
  end
end
