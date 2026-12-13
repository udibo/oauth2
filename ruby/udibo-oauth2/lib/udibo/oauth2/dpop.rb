# frozen_string_literal: true

module Udibo
  module OAuth2
    # Bind a single HTTP request to an ES256 key (RFC 9449).
    module Dpop
      # Algorithms accepted for proofs. Issuer keys are configured separately.
      SIGNING_ALGORITHMS = %w[ES256].freeze

      # Create a fresh proof. Keep the same dedicated key for the token's
      # lifetime. Supply the access token only for a protected resource request.
      # @example
      #   key = Udibo::OAuth2::SigningKey.generate
      #   Udibo::OAuth2::Dpop.proof(key: key, method: "POST", url: "https://issuer.example/token")
      def self.proof(key:, method:, url:, access_token: nil, nonce: nil, clock: Clock.new)
        raise ArgumentError, "expected a P-256 key" unless key.is_a?(SigningKey) && key.public_jwk["crv"] == "P-256"
        raise ArgumentError, "invalid method" unless method.is_a?(String) && /\A[A-Za-z][A-Za-z0-9_-]*\z/.match?(method)
        raise ArgumentError, "invalid nonce" unless nonce.nil? || nonce.is_a?(String)
        if !access_token.nil? && (!access_token.is_a?(Secret) || access_token.expose.empty?)
          raise ArgumentError, "expected a wrapped access token"
        end

        header = { "typ" => "dpop+jwt", "alg" => "ES256", "jwk" => key.public_jwk.slice("kty", "crv", "x", "y") }
        claims = { "htm" => method.upcase, "htu" => target(url), "jti" => SecureRandom.uuid, "iat" => clock.now.to_i }
        claims["nonce"] = nonce if nonce
        claims["ath"] = Crypto.base64url(OpenSSL::Digest::SHA256.digest(access_token.expose)) if access_token
        input = [header, claims].map { |part| Crypto.base64url(JSON.generate(part)) }.join(".")
        signer = JwsKey.new(JSON.parse(key.private_jwk.expose), "ES256", signing: true)
        Secret.new("#{input}.#{Crypto.base64url(signer.sign(input))}")
      end

      # Return the HTTP proof target without the query or fragment.
      # @example
      #   Udibo::OAuth2::Dpop.target("https://api.example/items?page=1")
      def self.target(url)
        uri = URI.parse(url)
        raise ArgumentError, "expected an HTTP target" unless uri.is_a?(URI::HTTP) && uri.host && !uri.userinfo

        uri.query = uri.fragment = nil
        uri.normalize.to_s
      rescue URI::InvalidURIError
        raise ArgumentError, "invalid proof target", cause: nil
      end
    end

    # Verify ES256 sender proofs with an atomic replay store.
    class DpopVerifier
      # Bind proofs to the application's clock and a shared store.
      # @example
      #   Udibo::OAuth2::DpopVerifier.new(replay: Udibo::OAuth2::MemoryDpopReplayStore.new)
      def initialize(replay:, clock: Clock.new, nonce_key: nil)
        raise ArgumentError, "missing replay store" unless replay
        raise ArgumentError, "nonce key needs 32 bytes" if nonce_key && nonce_key.expose.bytesize < 32

        @clock = clock
        @replay = replay
        @nonce_key = nonce_key
      end

      # Validate the signature, target, freshness and binding before spending the proof.
      # @example
      #   verifier = Udibo::OAuth2::DpopVerifier.new(replay: Udibo::OAuth2::MemoryDpopReplayStore.new)
      #   begin
      #     verifier.verify(Udibo::OAuth2::Request.new(method: "POST", url: "https://issuer.example/token"))
      #   rescue Udibo::OAuth2::Error => error
      #     error.code
      #   end
      def verify(request, access_token: nil, thumbprint: nil)
        proof = request.header("dpop")
        invalid! unless proof && request.values("dpop").length == 1 && proof.bytesize <= 16_384
        header = JSON.parse(Crypto.decode(proof.partition(".").first), object_class: UniqueMembers,
                                                                       allow_duplicate_key: false)
        invalid! unless header.is_a?(Hash) && header["typ"].to_s.downcase == "dpop+jwt"
        key = header["jwk"]
        invalid! unless key.is_a?(Hash) && key["kty"] == "EC" && key["crv"] == "P-256" && !key.key?("d")
        claims = Jwt.verify(proof, key: key, algorithm: "ES256", clock: @clock)
        invalid! unless claims && claims["htm"] == request.method && claims["htu"] == Dpop.target(request.url)
        jkt = Crypto.thumbprint(key)
        invalid! if thumbprint && jkt != thumbprint
        if access_token
          expected = Crypto.base64url(OpenSSL::Digest::SHA256.digest(access_token.expose))
          invalid! unless claims["ath"].is_a?(String) && Secret.new(expected).matches?(claims["ath"])
        end
        now = @clock.now.to_i
        id = claims["jti"]
        issued = claims["iat"]
        invalid! unless id.is_a?(String) && id.length.between?(1, 256)
        invalid! unless issued.is_a?(Numeric) && issued.between?(now - 60, now + 5)
        check_nonce(claims["nonce"], now) if @nonce_key && !access_token
        invalid! unless @replay.spend("#{jkt}:#{id}", expires_at: Time.at(issued + 61))
        jkt
      rescue ArgumentError, JSON::ParserError, TypeError
        invalid!
      end

      private

      def invalid!
        raise Error.new(code: "invalid_dpop_proof")
      end

      def check_nonce(value, now)
        period = now.div(60)
        choices = [period, period - 1].map do |tick|
          Crypto.base64url(OpenSSL::HMAC.digest("SHA256", (@nonce_key || raise).expose, tick.to_s))
        end
        return if value.is_a?(String) && choices.any? { |nonce| Secret.new(nonce).matches?(value) }

        raise Error.new(code: "use_dpop_nonce", headers: { "dpop-nonce" => choices.first })
      end
    end
  end
end
