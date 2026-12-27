# frozen_string_literal: true

module Udibo
  # JWT issuance and registration-time token size checks.
  module OAuth2
    # Generate RFC 9068 access tokens and opaque refresh credentials.
    class JwtTokenGenerator < TokenGenerator
      # Configure an issuer, signing provider and optional user claims callback.
      # @example
      #   keys = Udibo::OAuth2::StaticSigningKeyProvider.new([Udibo::OAuth2::SigningKey.generate])
      #   Udibo::OAuth2::JwtTokenGenerator.new(issuer: "https://issuer.example", signing_keys: keys)
      def initialize(issuer:, signing_keys:, audience: nil, lifetime_seconds: DEFAULTS.fetch("access_token_lifetime"),
                     max_token_bytes: DEFAULTS.fetch("max_access_token_bytes"), clock: Clock.new, user_claims: nil,
                     random: SecureRandom, **removed)
        raise ArgumentError, "unknown keyword. Use lifetime_seconds:" unless removed.empty?

        super(random: random)
        raise ArgumentError, "signing keys required" unless signing_keys
        raise ArgumentError, "issuer required" unless issuer.is_a?(String) && !issuer.empty?
        raise ArgumentError, "invalid lifetime" unless lifetime_seconds.is_a?(Integer) && lifetime_seconds.positive?
        raise ArgumentError, "invalid token size limit" unless max_token_bytes.is_a?(Numeric) && max_token_bytes.positive?

        @issuer = issuer.dup.freeze
        @keys = signing_keys
        @audience = audience&.dup&.freeze
        @lifetime = lifetime_seconds
        @limit = max_token_bytes
        @claims = user_claims
        @clock = clock
      end

      # Sign for the registered algorithm. Opaque clients retain opaque tokens.
      # Callbacks cannot replace the subject, issuer, audience, lifetime, scope or token binding.
      # @example
      #   keys = Udibo::OAuth2::StaticSigningKeyProvider.new([Udibo::OAuth2::SigningKey.generate])
      #   generator = Udibo::OAuth2::JwtTokenGenerator.new(issuer: "https://issuer.example", signing_keys: keys)
      #   app = Data.define(:id, :access_token_format, :access_token_signed_response_alg).new("app", "jwt", "ES256")
      #   generator.generate_access_token(client: app)
      def generate_access_token(client:, user: nil, scope: nil, authentication_context: nil, expires_at: nil,
                                resource: nil, extensions: nil)
        return super if client.access_token_format == "opaque"

        key = @keys.signing_key(client.access_token_signed_response_alg)
        now = @clock.now.to_i
        expiry = [now + @lifetime, expires_at&.to_i].compact.min
        callback = @claims
        # @type var extra: parameters
        extra = user && callback ? callback.call(user, scope, client, authentication_context) : {}
        raise Error.new(code: "server_error") unless extra.is_a?(Hash) && extra.keys.all?(String)

        payload = extra.except("scope", "scp", "act", "cnf").merge(
          "iss" => @issuer, "sub" => user ? user.id : client.id, "client_id" => client.id,
          "aud" => resource || @audience || client.id, "iat" => now, "exp" => expiry, "jti" => (@random || SecureRandom).uuid
        )
        payload["scope"] = scope.to_s if scope&.any?
        payload["act"] = extensions["actor"] if extensions && extensions["actor"]
        if extensions && extensions["confirmation"]
          payload["cnf"] = { "jkt" => extensions.fetch("confirmation").fetch("jkt") }
        end
        token = key.sign(payload, type: "at+jwt")
        raise Error.new(code: "server_error") if token.expose.bytesize > @limit

        token
      end
    end

    # Sign representative tokens when registering a client. Return only algorithms and byte counts.
    # @example
    #   keys = Udibo::OAuth2::StaticSigningKeyProvider.new([Udibo::OAuth2::SigningKey.generate])
    #   app = Data.define(:id, :access_token_format, :id_token_signed_response_alg).new("app", "opaque", "ES256")
    #   Udibo::OAuth2.check_client_token_sizes(app, issuer: "https://issuer.example", signing_keys: keys)
    def self.check_client_token_sizes(client, issuer:, signing_keys:, id_token: true, id_token_claims: {},
                                      access_token_claims: {}, subject: nil, audience: nil, scope: nil, clock: Clock.new,
                                      max_id_token_bytes: DEFAULTS.fetch("max_id_token_bytes"),
                                      max_access_token_bytes: DEFAULTS.fetch("max_access_token_bytes"))
      unless [max_id_token_bytes, max_access_token_bytes].all? { |n| n.is_a?(Numeric) && n.positive? }
        raise ArgumentError, "invalid token size limit"
      end

      now = clock.now.to_i
      placeholder = "00000000-0000-0000-0000-000000000000"
      sub = subject || placeholder
      common = { "iss" => issuer, "aud" => client.id, "iat" => now, "exp" => now + 3600 }
      # @type var sizes: Hash[Symbol, Hash[Symbol, untyped]]
      sizes = {}
      if id_token
        key = signing_keys.signing_key(client.id_token_signed_response_alg)
        payload = { "sub" => sub }.merge(id_token_claims).merge(common).merge("nonce" => "x" * 43, "auth_time" => now)
        sizes[:id_token] = measure_token(key, payload, "JWT", max_id_token_bytes)
      end
      unless client.access_token_format == "opaque"
        key = signing_keys.signing_key(client.access_token_signed_response_alg)
        payload = access_token_claims.merge(common).merge("sub" => sub, "client_id" => client.id,
                                                          "aud" => audience || client.id, "jti" => placeholder,
                                                          "cnf" => { "jkt" => "x" * 43 })
        payload["scope"] = scope if scope && !scope.empty?
        sizes[:access_token] = measure_token(key, payload, "at+jwt", max_access_token_bytes)
      end
      sizes.freeze
    end

    def self.measure_token(key, payload, type, limit)
      bytes = key.sign(payload, type: type).expose.bytesize
      raise ArgumentError, "#{type} requires #{bytes} bytes, over the configured limit" if bytes > limit

      { alg: key.public_jwk.fetch("alg"), bytes: bytes }.freeze
    end
    private_class_method :measure_token
  end
end
