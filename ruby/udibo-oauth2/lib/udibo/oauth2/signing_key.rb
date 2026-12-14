# frozen_string_literal: true

require "securerandom"
require_relative "jws_key"

module Udibo
  module OAuth2
    # A validated signing key. Exporting the private JWK requires explicit access.
    class SigningKey
      # Issuer signing algorithms. ML-DSA availability depends on the OpenSSL build.
      ALGORITHMS = %w[ES256 RS256 ML-DSA-44 ML-DSA-65 ML-DSA-87].freeze

      # Public verification material, safe to include in a JWKS.
      # @example
      #   Udibo::OAuth2::SigningKey.generate.public_jwk
      attr_reader :public_jwk

      # Explicit private export as a wrapped JSON string.
      # @example
      #   Udibo::OAuth2::SigningKey.generate.private_jwk
      attr_reader :private_jwk

      # Generate an issuer key with a unique key ID. ML-DSA requires OpenSSL 3.5.
      # @example
      #   Udibo::OAuth2::SigningKey.generate(algorithm: "ES256")
      def self.generate(algorithm: "ES256", random: SecureRandom)
        material = case algorithm
                   when "ES256"
                     generate_ec
                   when "RS256"
                     generate_rsa
                   when *JwsKey::ML.keys
                     seed = random.random_bytes(32)
                     key = JwsKey.from_seed(seed, algorithm)
                     { "kty" => "AKP", "priv" => Crypto.base64url(seed), "pub" => Crypto.base64url(key.raw_public_key) }
                   else
                     raise ArgumentError, "unsupported signing algorithm"
                   end
        data = material.merge("kid" => random.uuid, "alg" => algorithm, "use" => "sig")
        new(Secret.new(JSON.generate(data)))
      end

      # Import an RSA, EC or ML-DSA private JWK from a secret store.
      # @example
      #   original = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::SigningKey.new(original.private_jwk)
      def initialize(private_jwk)
        jwk = JSON.parse(private_jwk.expose, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true)
        raise ArgumentError, "expected JWK" unless jwk.is_a?(Hash)

        algorithm = jwk.fetch("alg") { jwk["kty"] == "RSA" ? "RS256" : "ES256" }
        raise ArgumentError, "unsupported signing algorithm" unless ALGORITHMS.include?(algorithm)

        JwsKey.new(jwk, algorithm, signing: true)
        kid = jwk.fetch("kid") { Crypto.thumbprint(jwk) }
        raise ArgumentError, "invalid key ID" unless kid.is_a?(String)

        fields = case algorithm
                 when "ES256" then jwk.slice("kty", "crv", "x", "y")
                 when "RS256" then jwk.slice("kty", "e", "n")
                 else jwk.slice("kty", "pub")
                 end
        @public_jwk = fields.merge("kid" => kid, "alg" => algorithm, "use" => "sig").freeze
        @private_jwk = private_jwk
        freeze
      rescue JSON::ParserError
        raise ArgumentError, "invalid private JWK", cause: nil
      end

      # Sign a JWT without exposing the key to the caller.
      # @example
      #   Udibo::OAuth2::SigningKey.generate.sign({ "sub" => "account-1" })
      def sign(payload, type: "JWT")
        Jwt.sign(payload, key: private_jwk, algorithm: public_jwk.fetch("alg"), type: type)
      end

      def self.generate_ec
        key = OpenSSL::PKey::EC.generate("prime256v1")
        point = key.public_key or raise ArgumentError, "missing EC point"
        point = point.to_octet_string(:uncompressed)
        { "kty" => "EC", "crv" => "P-256", "x" => Crypto.base64url(point.byteslice(1, 32).to_s),
          "y" => Crypto.base64url(point.byteslice(33, 32).to_s),
          "d" => Crypto.base64url(binary(key.private_key).rjust(32, "\0")) }
      end

      def self.generate_rsa
        params = OpenSSL::PKey::RSA.generate(2048).params
        names = { "dp" => "dmp1", "dq" => "dmq1", "qi" => "iqmp" }
        fields = %w[n e d p q dp dq qi].to_h do |name|
          [name, Crypto.base64url(binary(params.fetch(names.fetch(name, name))))]
        end
        fields.merge("kty" => "RSA")
      end

      def self.binary(number)
        raise ArgumentError, "missing key material" unless number

        number.to_s(2)
      end
      private_class_method :generate_ec, :generate_rsa, :binary
    end
  end
end
