# frozen_string_literal: true

module Udibo
  module OAuth2
    # A DirectClient scoped to one BFF session, with storage adapters for sealed cookies.
    class BrowserClient < DirectClient
      def begin_login(scope, return_to)
        url = authorize(scope: scope)
        state = URI.decode_www_form(URI.parse(url).query.to_s).to_h.fetch("state")
        pending = pending_storage.take(Secret.new(state)) || raise(ArgumentError, "missing login state")
        [url, state, { "codeVerifier" => pending.fetch(:code_verifier).expose, "createdAt" => milliseconds,
                       "maxAge" => nil, "returnTo" => return_to }]
      end

      def complete(url, state, record)
        created = Time.at(Rational(record.fetch("createdAt"), 1000))
        pending_storage.set(Secret.new(state), { code_verifier: Secret.new(record.fetch("codeVerifier")),
                                                 created_at: created, max_age: record["maxAge"] })
        callback(url)
        @verified || {}
      end

      def resume(row, &persist)
        @tokens = row.fetch(:tokens)
        @expires_at = row[:expires_at]
        @subject = row[:sub]
        @persist = persist
        self
      end

      def snapshot
        { tokens: tokens, expires_at: @expires_at, sub: @subject, iss: @issuer, updated_at: @clock.now }
      end

      def remaining
        expiry = @expires_at
        (expiry - @clock.now).floor if expiry
      end

      def current_access_token(skew)
        expiry = remaining
        refresh if expiry && expiry <= skew && tokens.key?("refresh_token")
        tokens.fetch("access_token")
      end

      def proxy(request, url, headers, skew)
        current_access_token(skew)
        self.request(method: request.method, url: url, headers: headers, body: request.body)
      end

      def sign_out(target, rp_logout)
        revoke_best_effort
        end_session_url(target, rp_logout) || target
      end

      def initialize(issuer:, client_id:, id_token_keys: nil, **settings)
        @id_token_keys = id_token_keys
        super(issuer: issuer, client_id: client_id, **settings)
      end

      def logout_claims(token)
        tolerance = DEFAULTS.fetch("id_token_clock_tolerance")
        keys = id_token_key_set(token_kid(token))
        keys.each do |key|
          next unless key.is_a?(Hash)

          algorithm = key["alg"]
          next unless @id_token_algorithms.include?(algorithm)

          claims = Jwt.verify(token, key: key, algorithm: algorithm, clock: @clock, skew_seconds: tolerance)
          next unless claims && claims["iss"] == @issuer && Array(claims["aud"]).include?(@id)
          next unless claims["iat"].is_a?(Numeric) && claims["exp"].is_a?(Numeric) && !claims.key?("nonce")

          latest = @clock.now.to_i + tolerance
          next if claims["iat"] > latest
          next if claims.key?("nbf") && !(claims["nbf"].is_a?(Numeric) && claims["nbf"] <= latest)

          events = claims["events"]
          next unless events.is_a?(Hash) && events["http://schemas.openid.net/event/backchannel-logout"].is_a?(Hash)

          return claims
        end
        nil
      end

      private

      def token_kid(token)
        header = JSON.parse(Crypto.decode(token.partition(".").first), object_class: UniqueMembers,
                                                                       allow_duplicate_key: false)
        kid = header["kid"] if header.is_a?(Hash)
        kid if kid.is_a?(String)
      rescue StandardError
        nil
      end

      def revoke_best_effort
        revoke if @tokens&.key?("refresh_token")
      rescue StandardError
        nil
      end

      def end_session_url(target, rp_logout)
        return unless rp_logout && metadata["end_session_endpoint"]

        url = endpoint(url_for("end_session"))
        hint = @tokens&.fetch("id_token", nil)&.expose
        params = { "post_logout_redirect_uri" => target, "client_id" => @id, "id_token_hint" => hint }
        url.query = URI.encode_www_form(URI.decode_www_form(url.query.to_s) + params.compact.to_a)
        url.to_s
      rescue StandardError
        nil
      end

      def refresh_locked(scope)
        previous = tokens["refresh_token"]
        result = super
        @persist&.call(snapshot)
        result
      rescue Error => e
        @persist&.call(previous) if previous && e.upstream? && e.code == "invalid_grant"
        raise
      end

      def milliseconds
        (@clock.now.to_r * 1000).floor
      end

      def verify_id(token, nonce, max_age)
        subject = super
        @verified = JSON.parse(Crypto.decode(token.split(".").fetch(1)), freeze: true, object_class: UniqueMembers,
                                                                         allow_duplicate_key: false)
        subject
      end
    end
    private_constant :BrowserClient
  end
end
