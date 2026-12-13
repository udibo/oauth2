# frozen_string_literal: true

module Udibo
  module OAuth2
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
        invalid! unless claims && claims["htm"] == request.method && claims["htu"] == request.url.split(/[?#]/, 2).first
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
