# frozen_string_literal: true

require "openssl"

module Udibo
  module OAuth2
    # Protocol encodings and digest operations backed by OpenSSL.
    module Crypto
      MEMBERS = {
        "AKP" => %w[alg kty pub].freeze,
        "RSA" => %w[e kty n].freeze,
        "EC" => %w[crv kty x y].freeze,
        "OKP" => %w[crv kty x].freeze
      }.freeze
      private_constant :MEMBERS

      # Encode bytes as unpadded base64url.
      # @example
      #   Udibo::OAuth2::Crypto.base64url("hello")
      def self.base64url(bytes)
        [bytes].pack("m0").tr("+/", "-_").delete("=")
      end

      # Refuse padding, stray characters and nonzero unused bits.
      # @example
      #   Udibo::OAuth2::Crypto.decode("aGk")
      def self.decode(text)
        raise ArgumentError, "invalid base64url" unless /\A[a-zA-Z0-9_-]*\z/.match?(text)

        raw = (text.tr("-_", "+/") + ("=" * (-text.bytesize % 4))).unpack1("m0").to_s
        raise ArgumentError, "noncanonical base64url" unless base64url(raw) == text

        raw
      end

      # Validate the RFC 7636 alphabet and length.
      # @example
      #   Udibo::OAuth2::Crypto.valid_verifier?(Udibo::OAuth2::Secret.new("short"))
      def self.valid_verifier?(verifier)
        /\A[A-Za-z0-9._~-]{43,128}\z/.match?(verifier.expose)
      end

      # Generate a PKCE S256 code challenge.
      # @example
      #   Udibo::OAuth2::Crypto.challenge(Udibo::OAuth2::Secret.new("a" * 43))
      def self.challenge(verifier)
        raise ArgumentError, "invalid verifier" unless valid_verifier?(verifier)

        base64url(OpenSSL::Digest::SHA256.digest(verifier.expose))
      end

      # Compute the RFC 7638 thumbprint using the public fields only.
      # @example
      #   Udibo::OAuth2::Crypto.thumbprint("kty" => "RSA", "e" => "AQAB", "n" => "Aw")
      def self.thumbprint(jwk)
        names = MEMBERS.fetch(jwk["kty"]) { raise ArgumentError, "unsupported key type" }
        public_fields = names.to_h do |key|
          value = jwk[key]
          raise ArgumentError, "missing required key member" unless value.is_a?(String)

          [key, value]
        end
        base64url(OpenSSL::Digest::SHA256.digest(JSON.generate(public_fields)))
      end
    end
  end
end
