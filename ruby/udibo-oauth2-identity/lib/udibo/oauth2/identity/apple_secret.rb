# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Generate and cache wrapped ES256 client assertions for Sign in with Apple.
      class AppleClientSecret
        # Fixed audience of the client assertion.
        AUDIENCE = "https://appleid.apple.com"
        # Maximum allowed assertion lifetime in seconds.
        MAX_TTL = 15_777_000
        # Default assertion lifetime in seconds.
        DEFAULT_TTL = 15_552_000

        # Configure a factory for one Services ID with a private P-256 key.
        # @example
        #   pem = Udibo::OAuth2::Secret.new(OpenSSL::PKey::EC.generate("prime256v1").private_to_pem)
        #   Udibo::OAuth2::Identity::AppleClientSecret.new(team_id: "org", key_id: "key", client_id: "app", private_key: pem)
        def initialize(team_id:, key_id:, client_id:, private_key:, expires_in: DEFAULT_TTL, renew_before: 3600,
                       clock: Clock.new)
          unless [team_id, key_id, client_id].all? { |v| v.is_a?(String) && !v.strip.empty? } &&
                 expires_in.is_a?(Integer) && expires_in.between?(1, MAX_TTL) &&
                 renew_before.is_a?(Integer) && !renew_before.negative? && private_key.is_a?(Secret)
            raise ExternalError, "configuration"
          end

          @team = team_id.dup.freeze
          @kid = key_id.dup.freeze
          @client = client_id.dup.freeze
          @private_key = private_key
          @ttl = expires_in
          @renew = renew_before
          @clock = clock
          @lock = Mutex.new
          @cached = nil
          @issued = 0
        end

        # Return a cached assertion before the renewal window. Serialize concurrent renewals.
        # @example
        #   pem = Udibo::OAuth2::Secret.new(OpenSSL::PKey::EC.generate("prime256v1").private_to_pem)
        #   Udibo::OAuth2::Identity::AppleClientSecret.new(team_id: "team", key_id: "key", client_id: "app",
        #     private_key: pem).call
        def call
          @lock.synchronize do
            now = @clock.now.to_i
            cached = @cached
            return cached if cached && now >= @issued && now < @issued + @ttl - @renew

            value = sign(now)
            @issued = now
            @cached = value
          end
        end

        # Issue a fresh assertion without changing the factory cache.
        # @example
        #   pem = Udibo::OAuth2::Secret.new(OpenSSL::PKey::EC.generate("prime256v1").private_to_pem)
        #   Udibo::OAuth2::Identity::AppleClientSecret.new(team_id: "team", key_id: "key", client_id: "app",
        #     private_key: pem).generate
        def generate
          sign(@clock.now.to_i)
        end

        private

        def sign(now)
          key = OpenSSL::PKey.read(@private_key.expose, "")
          unless key.is_a?(OpenSSL::PKey::EC) && key.group&.curve_name == "prime256v1" && key.private?
            raise ExternalError, "configuration"
          end

          header = { "alg" => "ES256", "kid" => @kid }
          payload = { "sub" => @client, "iss" => @team, "aud" => AUDIENCE, "iat" => now, "exp" => now + @ttl }
          input = [header, payload].map { |data| Crypto.base64url(JSON.generate(data)) }.join(".")
          signature = OpenSSL::ASN1.decode(key.sign(OpenSSL::Digest.new("SHA256"), input))
          raw = signature.value.map { |number| number.value.to_s(2).rjust(32, "\0") }.join
          Secret.new("#{input}.#{Crypto.base64url(raw)}")
        rescue OpenSSL::OpenSSLError
          raise ExternalError.new("configuration"), cause: nil
        end
      end
    end
  end
end
