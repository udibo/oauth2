# frozen_string_literal: true

module Udibo
  module OAuth2
    # Helpers for the two remote token formats. Parse network data once,
    # then give the same immutable document to the application callbacks.
    class RemoteTokenReader
      def initialize(get_client:, max_response_bytes:, get_user: nil, transport: NetHttpTransport.new,
                     timeout_seconds: DEFAULTS.fetch("jwks_fetch_timeout"), **removed)
        unless removed.empty?
          raise ArgumentError,
                "unknown keyword. Use timeout_seconds: or, for JWKS, clock_skew_seconds:, " \
                "cache_max_age_seconds:, max_stale_seconds:, min_fetch_interval_seconds:"
        end
        unless timeout_seconds.is_a?(Numeric) && timeout_seconds.finite? && timeout_seconds.positive? &&
               max_response_bytes.is_a?(Integer) && max_response_bytes.positive?
          raise ArgumentError, "invalid token reader limits"
        end

        @client = get_client
        @user = get_user
        @transport = transport
        @timeout = timeout_seconds
        @limit = max_response_bytes
      end

      private

      def endpoint(url)
        uri = URI.parse(url)
        unless uri.is_a?(URI::HTTPS) && uri.hostname && !uri.fragment && !uri.userinfo
          raise ArgumentError, "expected HTTPS endpoint"
        end

        uri
      rescue URI::InvalidURIError
        raise ArgumentError, "invalid endpoint", cause: nil
      end

      def fetch_json(request)
        answer = begin
          @transport.call(request, timeout: @timeout, max_bytes: @limit)
        rescue StandardError => e
          raise Error.upstream(code: "temporarily_unavailable", cause: e)
        end
        raise Error.upstream(code: "temporarily_unavailable") if answer.status >= 500
        raise Error.upstream(code: "server_error") unless answer.status.between?(200, 299) && answer.body.bytesize <= @limit

        UniqueMembers.object(answer.body)
      rescue JSON::ParserError, ArgumentError => e
        raise Error.upstream(code: "server_error", cause: e)
      end

      def actor?(value, depth = 1)
        return false unless depth <= 8 && value.is_a?(Hash)
        return false unless %w[sub client_id].all? { |key| value[key].is_a?(String) && !value[key].empty? }

        !value.key?("act") || actor?(value["act"], depth + 1)
      end

      def build(raw, claims, jwt: false)
        expiry = claims["exp"]
        if claims.key?("exp")
          return unless (expiry.is_a?(Integer) || expiry.is_a?(Float)) && expiry.finite? && expiry.abs <= 8_640_000_000_000

          expires_at = Time.at(Rational((expiry * 1000).truncate, 1000)).utc
        end
        return if claims.key?("act") && !actor?(claims["act"])

        confirmation = claims["cnf"]
        thumbprint = confirmation["jkt"] if confirmation.is_a?(Hash)
        return if claims.key?("cnf") && !(thumbprint.is_a?(String) && !thumbprint.empty?)

        scope = claims["scope"]
        if jwt && scope.nil?
          scp = claims["scp"]
          return if scp.is_a?(Array) && !scp.all?(String)

          scope = scp.is_a?(Array) ? scp.join(" ") : scp
        end
        return unless scope.nil? || scope.is_a?(String)

        begin
          parsed = Scope.parse(scope) if scope
        rescue ArgumentError
          return
        end
        Token.new(client: @client.call(claims), user: @user&.call(claims), access_token: Secret.new(raw),
                  access_token_expires_at: expires_at, scope: parsed, claims: claims,
                  actor: claims["act"], confirmation: confirmation)
      end
    end
    private_constant :RemoteTokenReader

    # Ask a trusted authorization server about opaque tokens (RFC 7662).
    class IntrospectionTokenReader < RemoteTokenReader
      # Authenticate this API at an HTTPS introspection endpoint. Leave
      # cache_ttl_ms at zero for immediate revocation checks. Positive lifetimes
      # (up to 300000 ms) allow reuse until either clock or the token expires.
      # The oldest entry is evicted at cache_max_entries (default 10000).
      # Application mappers run on every lookup, including cache hits.
      # @example
      #   app = Data.define(:id)
      #   Udibo::OAuth2::IntrospectionTokenReader.new(introspection_endpoint: "https://issuer.example/introspect",
      #     client_id: "api", client_secret: Udibo::OAuth2::Secret.new("fixture"),
      #     get_client: ->(claims) { app.new(claims.fetch("client_id")) })
      def initialize(introspection_endpoint:, client_id:, client_secret:, clock: Clock.new,
                     cache_ttl_ms: 0, cache_max_entries: 10_000,
                     max_response_bytes: DEFAULTS.fetch("max_response_bytes"), **)
        super(max_response_bytes: max_response_bytes, **)
        raise ArgumentError if client_id.empty? || !client_secret.is_a?(Secret) || client_secret.expose.empty?

        unless cache_ttl_ms.is_a?(Integer) && cache_ttl_ms.between?(0, 300_000) &&
               cache_max_entries.is_a?(Integer) && cache_max_entries.between?(1, 9_007_199_254_740_991)
          raise ArgumentError, "invalid introspection cache limits"
        end

        @clock = clock
        @ttl = cache_ttl_ms
        @capacity = cache_max_entries
        @answers = {}
        @lock = Mutex.new
        @url = endpoint(introspection_endpoint).to_s.freeze
        @id = client_id.dup.freeze
        @secret = client_secret
      end

      # Map an active access token to application models. Refuse unbound DPoP credentials.
      # @example
      #   reader = Udibo::OAuth2::IntrospectionTokenReader.new(introspection_endpoint: "https://issuer.example/introspect",
      #     client_id: "api", client_secret: Udibo::OAuth2::Secret.new("fixture"), get_client: ->(_) {})
      #   reader.get_token("")
      def get_token(value)
        return if value.empty? || Secret.placeholder?(value)

        answer = @ttl.zero? ? introspect(value) : cached_answer(value)
        return unless answer["active"] == true && answer["token_type"].is_a?(String)

        scheme = answer.fetch("token_type").downcase(:ascii)
        return unless scheme == "bearer" || (scheme == "dpop" && answer["cnf"])

        build(value, answer)
      end

      private

      def cached_answer(value)
        key = Crypto.sha256(value)
        started = @clock.monotonic_seconds
        wall = @clock.now
        @lock.synchronize do
          entry = @answers[key]
          if entry
            mono, stored, data = entry
            return data if (started - mono) * 1000 < @ttl && (wall - stored) * 1000 < @ttl && live?(data, wall)

            @answers.delete(key)
          end
        end

        # Network calls and application callbacks must never hold the cache lock.
        answer = introspect(value)
        if answer["active"] == true && live?(answer, @clock.now) && JSON.generate(answer).bytesize <= @limit
          @lock.synchronize do
            @answers.delete(key)
            @answers[key] = [started, wall, answer]
            @answers.shift while @answers.size > @capacity
          end
        end
        answer
      end

      def live?(data, now)
        return true unless data.key?("exp")

        expiry = data["exp"]
        (expiry.is_a?(Integer) || expiry.is_a?(Float)) && expiry.finite? && expiry > now.to_r
      end

      def introspect(value)
        request = Request.new(method: "POST", url: @url,
                              headers: [%w[content-type application/x-www-form-urlencoded], %w[accept application/json],
                                        ["authorization", Basic.encode(@id, @secret)]],
                              body: URI.encode_www_form("token" => value))
        fetch_json(request)
      end
    end

    # Verify JWT access tokens locally against an issuer's rotating signing keys.
    class JwksTokenReader < RemoteTokenReader
      ALGORITHMS = (JwsKey::CURVES.keys + JwsKey::RSA + JwsKey::ML.keys).freeze
      KEY_TYPES = %w[EC RSA AKP].freeze
      CachedKeys = Data.define(:entries, :loaded)
      private_constant :ALGORITHMS, :KEY_TYPES, :CachedKeys

      # Pin issuer and API audience. Durations are in seconds.
      # @example
      #   app = Data.define(:id)
      #   Udibo::OAuth2::JwksTokenReader.new(issuer: "https://issuer.example", audience: "notes",
      #     get_client: ->(claims) { app.new(claims.fetch("client_id")) })
      def initialize(issuer:, audience:, jwks_uri: nil, algorithms: ALGORITHMS, types: ["at+jwt"],
                     client_id_claim: "client_id", token_id_claim: "jti", clock: Clock.new,
                     clock_skew_seconds: DEFAULTS.fetch("jwks_token_reader_clock_skew"),
                     cache_max_age_seconds: 600, max_stale_seconds: 86_400, min_fetch_interval_seconds: 30,
                     max_response_bytes: DEFAULTS.fetch("max_key_set_bytes"), **)
        super(max_response_bytes: max_response_bytes, **)
        @issuer = issuer.dup.freeze
        raise ArgumentError if endpoint(issuer).query

        @url = jwks_uri && endpoint(jwks_uri).to_s.freeze
        values = audience.is_a?(Array) ? audience : [audience]
        raise ArgumentError if values.empty? || !values.all? { |v| v.is_a?(String) && !v.empty? }
        raise ArgumentError unless algorithms.is_a?(Array) && algorithms.any? && (algorithms - ALGORITHMS).empty?
        raise ArgumentError unless types.is_a?(Array) && types.all? { |v| v.is_a?(String) && !v.empty? }

        durations = [clock_skew_seconds, cache_max_age_seconds, max_stale_seconds, min_fetch_interval_seconds]
        raise ArgumentError unless durations.all? { |s| s.is_a?(Integer) && s >= 0 }

        @audience = values.map { |v| v.dup.freeze }.freeze
        @algorithms = algorithms.map { |v| v.dup.freeze }.freeze
        @types = types.map { |v| v.downcase(:ascii).delete_prefix("application/").freeze }.freeze
        @client_id_claim = client_id_claim.dup.freeze
        @token_id_claim = token_id_claim.dup.freeze
        @clock = clock
        @skew = clock_skew_seconds
        @age = cache_max_age_seconds
        @stale = max_stale_seconds
        @interval = min_fetch_interval_seconds
        @lock = Mutex.new
        @refresh = Mutex.new
      end

      # Verify the compact signature and access-token claims before invoking application code.
      # @example
      #   reader = Udibo::OAuth2::JwksTokenReader.new(issuer: "https://issuer.example", audience: "notes",
      #     get_client: ->(_) {})
      #   reader.get_token("unrecognized")
      def get_token(value)
        return if value.empty? || Secret.placeholder?(value)

        header = UniqueMembers.header(value)
        return unless header

        alg, kid = header.values_at("alg", "kid")
        return unless @algorithms.include?(alg) && !header.key?("crit") && !header.key?("b64")
        return unless @types.empty? || @types.include?(header["typ"].to_s.downcase(:ascii).delete_prefix("application/"))

        initial = keys
        candidates = matching(initial, alg, kid)
        claims = verify(value, alg, candidates)
        if !claims && (!kid || candidates.empty?)
          updated = keys(force: true)
          claims = verify(value, alg, matching(updated, alg, kid)) unless initial.equal?(updated)
        end
        build(value, claims, jwt: true) if claims
      end

      private

      def verify(value, alg, candidates)
        candidates.each do |key|
          claims = Jwt.access_claims(value, key: key, algorithm: alg, clock: @clock, issuer: @issuer,
                                            audience: @audience, skew_seconds: @skew, types: @types,
                                            client_id_claim: @client_id_claim,
                                            token_id_claim: @token_id_claim)
          return claims if claims
        end
        nil
      end

      def matching(entries, alg, kid)
        entries.select { |key| (!kid || key["kid"] == kid) && key.fetch("alg", alg) == alg }
      end

      def keys(force: false)
        cached = cached_keys unless force
        return @refresh.synchronize { refresh_keys(force: force) } unless cached
        return cached.entries if fresh?(cached)

        # An interrupt such as Timeout's must not land between taking the lock and giving it back.
        Thread.handle_interrupt(Exception => :never) do
          return cached.entries unless @refresh.try_lock

          begin
            Thread.handle_interrupt(Exception => :immediate) { refresh_keys }
          ensure
            @refresh.unlock
          end
        end
      end

      def cached_keys
        cached = @lock.synchronize { @cached }
        cached if cached && !cached.entries.empty? && @clock.now <= cached.loaded + @stale
      end

      def fresh?(cached)
        @clock.now <= cached.loaded + @age
      end

      # Call only while holding @refresh.
      def refresh_keys(force: false)
        cached = cached_keys
        @lock.synchronize { @cached = cached }
        return cached.entries if cached && !force && fresh?(cached)

        now = @clock.now
        attempt = @attempt
        if attempt && now < attempt + @interval
          raise Error.upstream(code: "temporarily_unavailable") unless cached

          return cached.entries
        end

        @attempt = now
        begin
          entries = load_keys
          loaded = CachedKeys.new(entries: entries, loaded: @clock.now)
          @lock.synchronize { @cached = loaded }
          entries
        rescue Error
          cached_keys&.entries || raise
        end
      end

      def load_keys
        data = fetch_json(Request.new(method: "GET", url: @url || discover))
        entries = data["keys"]
        raise Error.upstream(code: "server_error") unless entries.is_a?(Array)

        entries.filter_map do |key|
          JwsKey::Published.new(key) if key.is_a?(Hash) && KEY_TYPES.include?(key["kty"])
        end.freeze
      end

      def discover
        issuer = endpoint(@issuer)
        path = issuer.path.to_s.delete_suffix("/")
        routes = ["/.well-known/oauth-authorization-server#{path}", "/.well-known/openid-configuration#{path}",
                  "#{path}/.well-known/openid-configuration"].uniq
        routes.each do |route|
          issuer.path = route
          begin
            data = fetch_json(Request.new(method: "GET", url: issuer.to_s))
            next unless data["issuer"] == @issuer && data["jwks_uri"].is_a?(String)

            return endpoint(data.fetch("jwks_uri")).to_s
          rescue ArgumentError, Error
            next
          end
        end
        raise Error.upstream(code: "server_error")
      end
    end

    # Route JWT-shaped access credentials without retrying a failed JWT at introspection.
    class CombinedTokenReader
      # Match access-token media types before choosing the reader.
      # @example
      #   reader = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.services.fetch(:tokens)
      #   Udibo::OAuth2::CombinedTokenReader.new(jwt: reader, introspection: reader)
      def initialize(jwt:, introspection:, jwt_types: ["at+jwt"])
        raise ArgumentError unless jwt_types.is_a?(Array) && jwt_types.any? && jwt_types.all?(String)

        @jwt = jwt
        @opaque = introspection
        @types = jwt_types.map { |v| v.downcase(:ascii).delete_prefix("application/").freeze }.freeze
      end

      # Forward one presentation to exactly one reader.
      # @example
      #   reader = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.services.fetch(:tokens)
      #   Udibo::OAuth2::CombinedTokenReader.new(jwt: reader, introspection: reader).get_token("unknown")
      def get_token(value)
        return if value.empty? || Secret.placeholder?(value)

        header = UniqueMembers.header(value)
        type = header && header["typ"].to_s.downcase(:ascii).delete_prefix("application/")
        (@types.include?(type) ? @jwt : @opaque).get_token(value)
      end
    end
  end
end
