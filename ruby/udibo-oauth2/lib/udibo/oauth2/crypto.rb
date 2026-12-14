# frozen_string_literal: true

require "openssl"
require "securerandom"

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

      # Shortest PKCE verifier in ASCII characters.
      CODE_VERIFIER_MIN_LENGTH = 43
      # Longest PKCE verifier in ASCII characters.
      CODE_VERIFIER_MAX_LENGTH = 128
      # Unreserved ASCII characters allowed in a PKCE verifier.
      CODE_VERIFIER_PATTERN = /\A[A-Za-z0-9._~-]+\z/

      # Compare strings through fixed-size digests. Use Secret#matches? for credentials.
      # @example
      #   Udibo::OAuth2::Crypto.secure_equal?("left", "right")
      def self.secure_equal?(left, right)
        OpenSSL.fixed_length_secure_compare(OpenSSL::Digest::SHA256.digest(left), OpenSSL::Digest::SHA256.digest(right))
      end

      # Hex digest for indexing high-entropy values.
      # @example
      #   Udibo::OAuth2::Crypto.sha256("example")
      def self.sha256(value)
        OpenSSL::Digest::SHA256.hexdigest(value)
      end

      # Generate a fresh URL-safe, unpadded credential.
      # @example
      #   Udibo::OAuth2::Crypto.random_token
      def self.random_token(bytes: 32)
        raise ArgumentError, "invalid byte count" unless bytes.is_a?(Integer) && bytes.positive?

        Secret.new(base64url(OpenSSL::Random.random_bytes(bytes)))
      end

      # Generate 32 bytes of entropy as a 43-character verifier.
      # @example
      #   Udibo::OAuth2::Crypto.generate_code_verifier
      def self.generate_code_verifier
        random_token
      end

      # Generate an unpredictable state for one sign-in.
      # @example
      #   Udibo::OAuth2::Crypto.generate_state
      def self.generate_state
        Secret.new(SecureRandom.uuid)
      end

      # Validate the syntax of built-in methods. Extensions define their own syntax.
      # @example
      #   Udibo::OAuth2::Crypto.valid_challenge?("a" * 43)
      def self.valid_challenge?(value, method: "S256")
        return true unless %w[S256 plain].include?(method)

        value.bytesize.between?(CODE_VERIFIER_MIN_LENGTH, CODE_VERIFIER_MAX_LENGTH) && CODE_VERIFIER_PATTERN.match?(value)
      end

      # Resolve an explicitly configured challenge function. Only S256 is enabled by default.
      # @example
      #   Udibo::OAuth2::Crypto.challenge_method("S256")
      def self.challenge_method(name, methods: nil)
        return method(:challenge) if !methods && name == "S256"

        handler = methods&.fetch(name, nil)
        handler if handler.respond_to?(:call)
      end

      # Verify a wrapped verifier against a registered challenge.
      # @example
      #   crypto = Udibo::OAuth2::Crypto
      #   verifier = crypto.generate_code_verifier
      #   crypto.verify_challenge?(verifier, crypto.challenge(verifier))
      def self.verify_challenge?(verifier, expected, method: "S256")
        return false unless method == "S256" && valid_verifier?(verifier)

        secure_equal?(challenge(verifier), expected)
      end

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
        valid_challenge?(verifier.expose)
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
