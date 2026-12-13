# frozen_string_literal: true

require_relative "jws_key"

module Udibo
  module OAuth2
    # JOSE signatures and RFC 9068 access token validation.
    module Jwt
      # Sign using a private JWK wrapped as JSON. The algorithm is explicit.
      # @example
      #   key = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::Jwt.sign({ "sub" => "user-1" }, key: key.private_jwk, algorithm: "ES256")
      def self.sign(payload, key:, algorithm:, type: "JWT")
        raise ArgumentError, "expected JWT claims" unless payload.is_a?(Hash)

        jwk = object(key.expose)
        signer = JwsKey.new(jwk, algorithm, signing: true)
        kid = jwk.fetch("kid") { Crypto.thumbprint(jwk) }
        raise ArgumentError, "invalid key id" unless kid.is_a?(String)

        header = { "alg" => algorithm, "typ" => type, "kid" => kid }
        input = [header, payload].map { |value| Crypto.base64url(JSON.generate(value)) }.join(".")
        Secret.new("#{input}.#{Crypto.base64url(signer.sign(input))}")
      rescue JSON::ParserError
        raise ArgumentError, "invalid private signing key", cause: nil
      end

      # Verify a signed JWT and check expiration when supplied. Use a profile
      # verifier for access tokens or ID tokens.
      # @example
      #   Udibo::OAuth2::Jwt.verify("invalid", key: {}, algorithm: "RS256", clock: Udibo::OAuth2::Clock.new)
      def self.verify(token, key:, algorithm:, clock:, skew_seconds: 0)
        checked(token, key, algorithm, clock.now, skew_seconds, false)&.last
      end

      # Return verified access token claims or nil. A caller must still enforce
      # sender constraints, including cnf, before granting access.
      # @example
      #   Udibo::OAuth2::Jwt.access_claims("bad", key: {}, algorithm: "ES256", clock: Udibo::OAuth2::Clock.new,
      #                                   issuer: "https://issuer.example", audience: "api")
      def self.access_claims(token, key:, algorithm:, clock:, issuer:, audience:, skew_seconds: 0)
        raise ArgumentError, "missing issuer or audience" if issuer.empty? || audience.empty?

        now = clock.now
        result = checked(token, key, algorithm, now, skew_seconds, true)
        return unless result

        header, claims = result
        return unless %w[at+jwt application/at+jwt].include?(header["typ"].to_s.downcase(:ascii))
        return unless claims["iss"] == issuer
        return unless %w[sub client_id jti].all? { |name| claims[name].is_a?(String) && !claims[name].empty? }
        return if %w[nonce at_hash c_hash s_hash].intersect?(claims.keys)
        return unless claims["iat"].is_a?(Numeric) && claims["iat"].finite?

        aud = claims["aud"]
        return unless aud == audience || (aud.is_a?(Array) && aud.include?(audience))

        if claims.key?("nbf")
          nbf = claims["nbf"]
          return unless nbf.is_a?(Numeric) && nbf.finite? && nbf <= now.to_i + skew_seconds
        end
        claims
      end

      def self.checked(token, key, algorithm, now, skew, required)
        return unless token.ascii_only?

        parts = token.split(".", -1)
        return unless parts.size == 3 && parts.none?(&:empty?)

        decoded = parts.map { |part| Crypto.decode(part) }
        header = object(decoded.fetch(0))
        return unless header["alg"] == algorithm && !header.key?("crit") && !header.key?("b64")
        return if key.key?("kid") && header.key?("kid") && key["kid"] != header["kid"]
        return unless JwsKey.new(key, algorithm).verify(parts.take(2).join("."), decoded.fetch(2))

        claims = object(decoded.fetch(1))
        return if Expiry.jwt?(now: now, exp: claims.fetch("exp", ABSENT), required: required, skew_seconds: skew)

        [header, claims]
      rescue ArgumentError, JSON::ParserError, OpenSSL::OpenSSLError
        nil
      end

      def self.object(bytes)
        text = bytes.dup.force_encoding(Encoding::UTF_8)
        raise ArgumentError, "invalid UTF-8" unless text.valid_encoding?

        value = JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true, max_nesting: 64)
        raise ArgumentError, "expected JSON object" unless value.is_a?(Hash)

        value
      end
      private_class_method :checked, :object
    end
  end
end
