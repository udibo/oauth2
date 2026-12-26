# frozen_string_literal: true

module Udibo
  module OAuth2
    # Authenticate an HTTP request before invoking the protected application.
    class ResourceServer
      # Capture the access token from a complete Bearer authorization field.
      BEARER_TOKEN = %r{\A *[Bb][Ee][Aa][Rr][Ee][Rr] +([A-Za-z0-9._~+/-]+=*) *\z}
      # Capture the access token from a complete DPoP authorization field.
      DPOP_TOKEN = %r{\A *[Dd][Pp][Oo][Pp] +([A-Za-z0-9._~+/-]+=*) *\z}

      # Supply a token reader and optional proof verifier for sender-constrained tokens.
      # @example
      #   reader = Object.new
      #   def reader.get_token(_value) = nil
      #   Udibo::OAuth2::ResourceServer.new(token_reader: reader)
      def initialize(token_reader:, realm: DEFAULTS.fetch("realm"), clock: Clock.new,
                     clock_skew_seconds: DEFAULTS.fetch("resource_server_clock_skew"), dpop: nil,
                     max_token_body_bytes: DEFAULTS.fetch("max_token_body_bytes"), error_format: :oauth2,
                     scope_satisfied: nil, **removed)
        raise ArgumentError, "unknown keyword. Use clock_skew_seconds:" unless removed.empty?
        raise ArgumentError, "missing token reader" unless token_reader
        raise ArgumentError, "invalid clock skew" unless clock_skew_seconds.is_a?(Integer) && clock_skew_seconds >= 0
        unless max_token_body_bytes.is_a?(Integer) && max_token_body_bytes.positive?
          raise ArgumentError, "invalid request limit"
        end
        raise ArgumentError, "invalid error format" unless %i[oauth2 problem_details].include?(error_format)

        @scope_satisfied = scope_satisfied
        @reader = token_reader
        @clock = clock
        @realm = HttpBoundary.realm(realm).freeze
        @skew = clock_skew_seconds
        @limit = max_token_body_bytes
        @dpop = dpop
        @format = error_format
      end

      # Return the token after expiry, sender binding and scope checks.
      # @example
      #   reader = Object.new
      #   def reader.get_token(_value) = nil
      #   api = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
      #   begin
      #     api.authenticate(Udibo::OAuth2::Request.new(method: "GET", url: "https://api.example/"))
      #   rescue Udibo::OAuth2::Error => error
      #     error.code
      #   end
      def authenticate(request, required_scope: nil)
        raise ArgumentError, "invalid scope" if required_scope && !required_scope.is_a?(Scope)

        scheme, value = presented(request)
        raise Error.new(code: "access_denied", message: "authentication required") unless value
        raise Error.new(code: "invalid_token") if value.empty? || Secret.placeholder?(value)

        token = @reader.get_token(value)
        if !token || Expiry.stored?(now: @clock.now, expires_at: token.access_token_expires_at, skew_seconds: @skew)
          raise Error.new(code: "invalid_token")
        end

        binding = token.confirmation
        if scheme == "DPoP"
          verifier = @dpop
          raise Error.new(code: "invalid_token") unless binding && verifier

          begin
            verifier.verify(request, access_token: token.access_token, thumbprint: binding.fetch("jkt"))
          rescue Error => e
            raise Error.new(code: "invalid_token", cause: e)
          end
        elsif binding
          raise Error.new(code: "invalid_token")
        end
        if required_scope && Scope.satisfied?(granted: token.scope, required: required_scope, &@scope_satisfied) != true
          raise Error.new(code: "insufficient_scope")
        end

        token
      end

      # Return the application's response or an OAuth error with an RFC 6750 challenge.
      # @example
      #   reader = Object.new
      #   def reader.get_token(_value) = nil
      #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://api.example/")
      #   api = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
      #   api.protect(request) { |token| Udibo::OAuth2::Response.new(status: 200, body: token.client.id) }
      def protect(request, required_scope: nil)
        yield authenticate(request, required_scope: required_scope)
      rescue StandardError => e
        error = Error.at_boundary(e)
        challenge = build_challenge(error, required_scope) if [401, 403].include?(error.status)
        HttpBoundary.failure(error, challenge: challenge, format: @format, cache: false)
      end

      private

      def presented(request)
        headers = request.values("authorization")
        raise Error.new(code: "invalid_request") if headers.length > 1

        header = headers.first.to_s
        bearer = BEARER_TOKEN.match(header)
        return ["Bearer", bearer[1]] if bearer

        proof = DPOP_TOKEN.match(header) if @dpop
        return ["DPoP", proof[1]] if proof

        if request.method == "POST" && request.body.bytesize <= @limit &&
           request.header("content-type").to_s.start_with?("application/x-www-form-urlencoded")
          return ["Bearer", HttpBoundary.form(request, @limit)["access_token"]]
        end

        [nil, nil]
      end

      def build_challenge(error, required)
        schemes = @dpop ? %w[Bearer DPoP] : ["Bearer"]
        schemes.map do |name|
          parts = [%(realm="#{@realm}")]
          parts << 'algs="ES256"' if name == "DPoP"
          if PROTOCOL.fetch("#{name.downcase}_errors").include?(error.code)
            parts << %(error="#{error.code}")
            description = error.description.gsub(/[^\x20-\x21\x23-\x5b\x5d-\x7e]/, "")
            parts << %(error_description="#{description}") unless description.empty?
          end
          parts << %(scope="#{required}") if required && error.code == "insufficient_scope"
          "#{name} #{parts.join(', ')}"
        end.join(", ")
      end
    end
  end
end
