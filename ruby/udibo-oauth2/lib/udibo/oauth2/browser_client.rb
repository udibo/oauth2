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
        revoke if tokens.key?("refresh_token")
        return target unless rp_logout && metadata["end_session_endpoint"]

        url = endpoint(url_for("end_session"))
        params = { "post_logout_redirect_uri" => target, "client_id" => @id, "id_token_hint" => tokens["id_token"]&.expose }
        url.query = URI.encode_www_form(URI.decode_www_form(url.query.to_s) + params.compact.to_a)
        url.to_s
      end

      def logout_claims(token)
        keys = object(get(url_for("jwks"), max_bytes: 262_144)).fetch("keys")
        keys.each do |key|
          algorithm = key["alg"]
          next unless %w[ES256 RS256].include?(algorithm)

          claims = Jwt.verify(token, key: key, algorithm: algorithm, clock: @clock)
          next unless claims && claims["iss"] == @issuer && Array(claims["aud"]).include?(@id)
          next unless claims["iat"].is_a?(Numeric) && claims["exp"].is_a?(Numeric) && !claims.key?("nonce")

          events = claims["events"]
          next unless events.is_a?(Hash) && events["http://schemas.openid.net/event/backchannel-logout"].is_a?(Hash)

          return claims
        end
        nil
      end

      private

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
