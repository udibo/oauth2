# frozen_string_literal: true

require "securerandom"

module Udibo
  module OAuth2
    # One synchronous OAuth client session. Keep separate sessions for separate users.
    class DirectClient
      # The ID token signature algorithms accepted unless id_token_algorithms names others.
      DEFAULT_ID_TOKEN_ALGORITHMS = %w[ES256 RS256].freeze

      # Configure discovery or explicitly supply string-keyed endpoint URLs.
      # HTTP and private destinations each require an explicit opt-in. Name ML-DSA-44, ML-DSA-65 or
      # ML-DSA-87 in id_token_algorithms to accept post-quantum ID tokens; it needs OpenSSL 3.5.
      # @example
      #   Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #                                  redirect_uri: "https://app.example/cb")
      def initialize(issuer:, client_id:, redirect_uri: nil, client_secret: nil, token_endpoint_auth_method: nil,
                     endpoints: nil, clock: Clock.new, transport: nil, discovery_cache: nil,
                     auth_request_storage: nil, token_storage: MemoryTokenStorage.new, refresh_token_storage: nil,
                     timeout_seconds: DEFAULTS.fetch("request_timeout"), id_token_algorithms: DEFAULT_ID_TOKEN_ALGORITHMS,
                     allow_private_network: false, allow_insecure_endpoints: false, dpop: false, **removed)
        raise ArgumentError, "unknown keyword. Use timeout_seconds:" unless removed.empty?
        raise ArgumentError, "invalid client id" unless client_id.is_a?(String) && !client_id.empty?
        if client_secret && (!client_secret.is_a?(Secret) || client_secret.expose.empty?)
          raise ArgumentError,
                "invalid secret"
        end
        unless timeout_seconds.is_a?(Numeric) && timeout_seconds.finite? && timeout_seconds.positive?
          raise ArgumentError,
                "invalid deadline"
        end
        raise ArgumentError, "invalid policy" unless [allow_insecure_endpoints, dpop].all? { |v| [true, false].include?(v) }

        @id_token_algorithms = checked_id_token_algorithms(id_token_algorithms)
        @insecure = allow_insecure_endpoints
        origin = endpoint(issuer)
        raise ArgumentError, "invalid issuer" if origin.query

        @issuer = issuer.dup.freeze
        @id = client_id.dup.freeze
        @redirect = redirect_uri&.dup&.freeze
        @secret = client_secret
        @auth = (token_endpoint_auth_method || (client_secret ? "client_secret_basic" : "none")).dup.freeze
        valid = client_secret ? %w[client_secret_basic client_secret_post] : ["none"]
        raise ArgumentError, "invalid client authentication" unless valid.include?(@auth)

        @fixed = endpoints&.transform_values { |url| endpoint(url).to_s.freeze }&.freeze
        @transport = transport || NetHttpTransport.new(allow_private_network: allow_private_network)
        @cache = discovery_cache || MemoryDiscoveryCache.new(clock: clock)
        @clock = clock
        @timeout = timeout_seconds
        @lock = Mutex.new
        @listeners = []
        @events = []
        @pending = auth_request_storage
        @token_storage = token_storage
        @refresh_storage = refresh_token_storage
        @tokens = nil
        @expires_at = nil
        @subject = nil
        @proof_key = dpop ? SigningKey.generate : nil
        @nonces = {}
        restore_session
      end

      # Keep all session state out of logs.
      # @example
      #   Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app").inspect
      def inspect
        "#<#{self.class} [REDACTED]>"
      end

      # Build the browser destination, keeping a single-use state and PKCE verifier.
      # @example
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #     redirect_uri: "https://app.example/cb", endpoints: { "authorization" => "https://issuer.example/authorize" })
      #   client.authorize(scope: "openid read")
      def authorize(scope: nil, extra: {}, origin: nil)
        pending_storage
        refresh_storage
        redirect = @redirect || raise(ArgumentError, "redirect URI required")
        target = endpoint(url_for("authorization"))
        target = at_origin(target, origin) if origin
        state = Crypto.generate_state
        verifier = Crypto.generate_code_verifier
        parameters = { "response_type" => "code", "client_id" => @id, "redirect_uri" => redirect,
                       "state" => state.expose, "code_challenge_method" => "S256",
                       "code_challenge" => Crypto.challenge(verifier) }
        parameters["scope"] = Scope.parse(scope.to_s).to_s unless scope.nil? || scope.to_s.empty?
        extra.each do |name, value|
          unless name.is_a?(String) && value.is_a?(String) && !parameters.key?(name) && name != "client_secret"
            raise ArgumentError, "invalid authorization parameter"
          end

          parameters[name] = value
        end
        existing = URI.decode_www_form(target.query.to_s)
        raise ArgumentError, "ambiguous authorization URL" if existing.any? { |key, _| parameters.key?(key) }

        target.query = URI.encode_www_form(existing + parameters.to_a)
        age = extra["max_age"]
        raise ArgumentError, "invalid max_age" if age && !/\A[0-9]{1,16}\z/.match?(age)

        pending_storage.set(state, { code_verifier: verifier, created_at: @clock.now, nonce: extra["nonce"],
                                     scope: parameters["scope"], max_age: age&.to_i })
        target.to_s
      end

      # Finish the browser callback and return an immutable token set with wrapped credentials.
      # @example
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #                                           redirect_uri: "https://app.example/cb")
      #   begin
      #     client.callback("https://app.example/cb?state=unknown")
      #   rescue ArgumentError
      #     # This session never issued that state.
      #   end
      def callback(url, max_age: nil, origin: nil)
        refresh_storage
        target = URI.parse(url)
        redirect = @redirect || raise(ArgumentError, "redirect URI required")
        raise ArgumentError, "unexpected redirect" unless url.partition("?").first == redirect.partition("?").first &&
                                                          !target.fragment

        query = target.query.to_s
        if redirect.include?("?")
          prefix = "#{redirect.partition('?').last}&"
          raise ArgumentError, "unexpected redirect query" unless query.start_with?(prefix)

          query = query.delete_prefix(prefix)
        end
        pairs = URI.decode_www_form(query)
        params = pairs.to_h
        raise ArgumentError, "repeated callback parameter" unless params.size == pairs.size

        state = params.fetch("state") { raise ArgumentError, "missing state" }
        session_operation do
          pending = take_pending(pending_storage, Secret.new(state))
          verify_authorization_response_issuer(params, origin: origin)
          raise Error.upstream(code: params.fetch("error")) if params.key?("error")

          code = params.fetch("code", "")
          raise ArgumentError, "missing authorization code" if code.empty? || Secret.placeholder?(code)

          commit_exchange(exchange_code(Secret.new(code), pending, redirect, max_age))
        end
      end

      # Verify the callback issuer, including on error responses. Supply only a trusted
      # origin configured by the application when retargeting the authorization URL.
      # @example
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     endpoints: {"authorization" => "https://issuer.example/authorize"})
      #   client.verify_authorization_response_issuer({"iss" => "https://issuer.example"})
      def verify_authorization_response_issuer(params, origin: nil)
        accepted = [@issuer]
        accepted << at_origin(endpoint(@issuer), origin).to_s if origin
        required = metadata["authorization_response_iss_parameter_supported"] == true
        return unless required || params.key?("iss")

        issuer = params["iss"]
        issuer = issuer.first if issuer.is_a?(Array) && issuer.size == 1
        raise ArgumentError, "unexpected issuer" unless issuer.is_a?(String) && accepted.include?(issuer)

        nil
      end

      # Refresh the held credentials, keeping the old refresh token when the issuer omits a successor.
      # @example
      #   transport = Object.new
      #   def transport.call(*, **)
      #     Udibo::OAuth2::Response.new(status: 200, body: '{"access_token":"a","token_type":"Bearer","refresh_token":"r"}')
      #   end
      #   endpoints = { "token" => "https://issuer.example/token", "revocation" => "https://issuer.example/revoke",
      #                 "device_authorization" => "https://issuer.example/device" }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #                                            endpoints: endpoints, transport: transport)
      #   client.device_poll(device_code: Udibo::OAuth2::Secret.new("example"))
      #   client.refresh
      def refresh(scope: nil)
        session_operation { refresh_locked(scope) }
      end

      # Revoke one held credential at the issuer.
      # @example
      #   transport = Object.new
      #   def transport.call(*, **)
      #     Udibo::OAuth2::Response.new(status: 200, body: '{"access_token":"a","token_type":"Bearer","refresh_token":"r"}')
      #   end
      #   endpoints = { "token" => "https://issuer.example/token", "revocation" => "https://issuer.example/revoke",
      #                 "device_authorization" => "https://issuer.example/device" }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #                                            endpoints: endpoints, transport: transport)
      #   client.device_poll(device_code: Udibo::OAuth2::Secret.new("example"))
      #   client.revoke
      def revoke(token_type_hint: "refresh_token")
        raise ArgumentError, "invalid token type" unless %w[access_token refresh_token].include?(token_type_hint)

        @lock.synchronize do
          credential = tokens.fetch(token_type_hint)
          post("revocation", { "token" => credential.expose, "token_type_hint" => token_type_hint })
          nil
        end
      end

      # Send an authenticated request. Retry at most once after an invalid-token challenge.
      # @example
      #   transport = Object.new
      #   def transport.call(*, **)
      #     Udibo::OAuth2::Response.new(status: 200, body: '{"access_token":"a","token_type":"Bearer","refresh_token":"r"}')
      #   end
      #   endpoints = { "token" => "https://issuer.example/token", "revocation" => "https://issuer.example/revoke",
      #                 "device_authorization" => "https://issuer.example/device" }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #                                            endpoints: endpoints, transport: transport)
      #   client.device_poll(device_code: Udibo::OAuth2::Secret.new("example"))
      #   client.request(method: "GET", url: "https://api.example/")
      def request(method:, url:, headers: [], body: "")
        endpoint(url)
        session_operation do
          request_locked(method, url, headers, body)
        end
      end

      # Request credentials for the device authorization flow. Both codes and the
      # complete verification link, which carries the user code, are secrets.
      # @example
      #   transport = Object.new
      #   def transport.call(*, **)
      #     Udibo::OAuth2::Response.new(status: 200, body: '{"access_token":"a","token_type":"Bearer","refresh_token":"r"}')
      #   end
      #   endpoints = { "token" => "https://issuer.example/token", "revocation" => "https://issuer.example/revoke",
      #                 "device_authorization" => "https://issuer.example/device" }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #                                            endpoints: endpoints, transport: transport)
      #   client.device_poll(device_code: Udibo::OAuth2::Secret.new("example"))
      #   client.device_authorize(scope: "read")
      def device_authorize(scope: nil)
        refresh_storage
        form = { "client_id" => @id }
        form["scope"] = Scope.parse(scope.to_s).to_s if scope
        @lock.synchronize do
          data = post("device_authorization", form)
          wrap(data, %w[device_code user_code verification_uri_complete])
        end
      end

      # Make one device grant request. The caller schedules the next poll.
      # @example
      #   transport = Object.new
      #   def transport.call(*, **)
      #     Udibo::OAuth2::Response.new(status: 200, body: '{"access_token":"a","token_type":"Bearer","refresh_token":"r"}')
      #   end
      #   endpoints = { "token" => "https://issuer.example/token", "revocation" => "https://issuer.example/revoke",
      #                 "device_authorization" => "https://issuer.example/device" }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #                                            endpoints: endpoints, transport: transport)
      #   client.device_poll(device_code: Udibo::OAuth2::Secret.new("example"))
      #   client.device_poll(device_code: Udibo::OAuth2::Secret.new("example"))
      def device_poll(device_code:)
        refresh_storage
        raise ArgumentError, "device code required" unless device_code.is_a?(Secret) && !device_code.expose.empty?

        session_operation do
          grant({ "grant_type" => GrantType::DEVICE_CODE.to_s, "device_code" => device_code.expose })
        end
      end

      # Poll immediately, waiting between attempts until authorization or the UTC deadline.
      # Supply a block to schedule each delay in seconds. Raising from it cancels the poll.
      # A concurrent change of session credentials cancels the suspended poll.
      # @example
      #   transport = ->(*, **) { Udibo::OAuth2::Response.new(status: 200,
      #     body: '{"access_token":"a","token_type":"Bearer"}') }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #     endpoints: { "token" => "https://issuer.example/token" }, transport: transport)
      #   client.poll_device_token(device_code: Udibo::OAuth2::Secret.new("example"))
      def poll_device_token(device_code:, interval: 5, expires_at: @clock.now + 1800)
        refresh_storage
        raise ArgumentError, "invalid deadline" unless expires_at.is_a?(Time)
        raise ArgumentError, "invalid interval" unless interval.is_a?(Integer)
        raise ArgumentError, "device code required" unless device_code.is_a?(Secret) && !device_code.expose.empty?

        delay = [1, interval].max
        original = @lock.synchronize { @tokens }
        loop do
          begin
            session_operation do
              raise Error.upstream(code: "invalid_grant") if @clock.now >= expires_at || !original.equal?(@tokens)

              return grant({ "grant_type" => GrantType::DEVICE_CODE.to_s, "device_code" => device_code.expose })
            end
          rescue Error => e
            raise unless e.upstream? && %w[authorization_pending slow_down].include?(e.code)

            delay += 5 if e.code == "slow_down"
          end
          remaining = expires_at - @clock.now
          raise Error.upstream(code: "invalid_grant") unless remaining.positive?

          seconds = [delay, remaining].min
          block_given? ? yield(seconds) : sleep(seconds)
        end
      end

      # Introspect a wrapped access or refresh token as a confidential client.
      # @example
      #   transport = ->(*, **) { Udibo::OAuth2::Response.new(status: 200, body: '{"active":false}') }
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     auth_request_storage: Udibo::OAuth2::MemoryAuthRequestStorage.new,
      #     refresh_token_storage: Udibo::OAuth2::MemoryRefreshTokenStorage.new,
      #     client_secret: Udibo::OAuth2::Secret.new("example"), transport: transport,
      #     endpoints: { "introspection" => "https://issuer.example/introspect" })
      #   client.introspect(Udibo::OAuth2::Secret.new("token")).fetch("active")
      def introspect(token, token_type_hint: nil)
        raise ArgumentError, "confidential client required" unless @secret
        raise ArgumentError, "token required" unless token.is_a?(Secret) && !token.expose.empty?
        raise ArgumentError, "invalid token type" unless [nil, "access_token", "refresh_token"].include?(token_type_hint)

        form = { "token" => token.expose }
        form["token_type_hint"] = token_type_hint if token_type_hint
        data = @lock.synchronize { post("introspection", form) }
        raise TransportError, "invalid introspection response" unless [true, false].include?(data["active"])

        data
      end

      # Exchange a code without writing the client's token stores. Validate the
      # callback URI and issuer first, or use callback for a complete sign-in.
      # The pending record is consumed once, even when token validation fails.
      # @example
      #   pending = Udibo::OAuth2::MemoryAuthRequestStorage.new
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     redirect_uri: "https://app.example/callback", auth_request_storage: pending)
      #   begin
      #     client.exchange_authorization_code(code: Udibo::OAuth2::Secret.new("code"),
      #       state: Udibo::OAuth2::Secret.new("unknown"))
      #   rescue ArgumentError
      #     # No such pending authorization in this browser.
      #   end
      def exchange_authorization_code(code:, state:, auth_request_storage: pending_storage)
        check_credential(code)
        check_credential(state)
        redirect = @redirect || raise(ArgumentError, "redirect URI required")
        @lock.synchronize do
          pending = take_pending(auth_request_storage, state)
          result = exchange_code(code, pending, redirect, nil)
          pending.slice(:return_to, :max_age, :scope_forwarded, :replaces_session).merge(result).freeze
        end
      end

      # Return a verified token bundle and any rotated refresh token without
      # changing the active session. Pass the previous bundle to bind the subject.
      # When no new refresh token arrives the caller retains the original.
      # @example
      #   transport = lambda do |*, **|
      #     Udibo::OAuth2::Response.new(status: 200, body: '{"access_token":"demo","token_type":"Bearer"}')
      #   end
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     transport: transport, endpoints: { "token" => "https://issuer.example/token" })
      #   client.exchange_refresh_token(Udibo::OAuth2::Secret.new("refresh")).fetch(:tokens)
      def exchange_refresh_token(refresh_token, previous: nil)
        check_credential(refresh_token)
        raise ArgumentError, "invalid previous bundle" unless previous.nil? || previous.is_a?(TokenBundle)

        @lock.synchronize do
          exchange_tokens({ "grant_type" => "refresh_token", "refresh_token" => refresh_token.expose },
                          subject: previous&.subject)
        end
      end

      # Snapshot returned when no usable or renewable credentials remain.
      SIGNED_OUT = { authenticated: false, user: nil, session_expires_in: nil, logout_url: nil }.freeze

      # Resolve verified ID claims or the configured UserInfo response.
      # @example
      #   Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app").user
      def user
        session_operation { resolve_user }
      end

      # Inspect the current session. A renewable expired token reports zero
      # seconds remaining. Fail closed when identity resolution fails.
      # @example
      #   Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app").session
      def session
        session_operation { session_snapshot }
      rescue StandardError
        SIGNED_OUT
      end

      # Attempt background renewal. A transient failure preserves the session.
      # @example
      #   Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app").renew_session
      def renew_session
        session_operation(quiet: true) do
          begin
            refresh_locked(nil) if @tokens&.key?("refresh_token")
          rescue StandardError
            # A dead grant has already cleared local credentials.
          end
          session_snapshot
        end
      rescue StandardError
        SIGNED_OUT
      end

      # Clear this session and pending authorizations before attempting
      # revocation. The optional end-session URL can contain an ID token.
      # Unwrap it only at the redirect boundary. Use a registered return URI.
      # @example
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app",
      #     endpoints: { "end_session" => "https://issuer.example/end-session" })
      #   client.logout(return_to: "https://app.example/")
      def logout(return_to: nil)
        session_operation do
          previous = @tokens || {}
          begin
            clear_session
            @events << { type: :logged_out, reason: :user }
          ensure
            revoke_on_logout(previous["refresh_token"])
          end
          logout_redirect(previous["id_token"], return_to)
        end
      end

      # Observe committed session changes. The returned callable removes the
      # subscription. Listeners run outside the session lock and may read the
      # session. Treat all event fields as private application data.
      # @example
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app")
      #   events = []
      #   unsubscribe = client.subscribe { |event| events << event.fetch(:type) }
      #   unsubscribe.call
      def subscribe(&listener)
        raise ArgumentError, "listener required" unless listener

        @lock.synchronize { @listeners << listener unless @listeners.include?(listener) }
        lambda {
          @lock.synchronize { @listeners.delete(listener) }
          nil
        }
      end

      # Observe session changes while the block runs, even when it raises.
      # @example
      #   client = Udibo::OAuth2::DirectClient.new(issuer: "https://issuer.example", client_id: "app")
      #   events = []
      #   client.with_subscription(->(event) { events << event }) { :done }
      def with_subscription(listener)
        stop = subscribe { |event| listener.call(event) }
        begin
          yield
        ensure
          stop.call
        end
      end

      private

      def session_operation(quiet: false)
        # @type var listeners: Array[listener]
        listeners = []
        events = [] # : Array[event]
        @lock.synchronize do
          @events = events
          listeners = @listeners.dup
          begin
            yield
          rescue StandardError => e
            pending = e.is_a?(Error) && %w[authorization_pending slow_down].include?(e.code)
            events << { type: :error, error: e } unless quiet || pending || events.last&.fetch(:type) == :logged_out
            raise
          ensure
            @events = []
          end
        end
      ensure
        events.each do |event|
          event.freeze
          listeners.each do |listener|
            notify_listener(listener, event)
          rescue StandardError
            # Observers cannot change a completed operation's result.
            next
          end
        end
      end

      def notify_listener(listener, event)
        active = Thread.current[:udibo_oauth2_listeners]
        return if active&.include?(listener)

        begin
          Thread.current[:udibo_oauth2_listeners] = [*active, listener]
          listener.call(event)
        ensure
          Thread.current[:udibo_oauth2_listeners] = active
        end
      end

      def request_locked(method, url, headers, body)
        refresh_locked(nil) if @tokens && !tokens.key?("access_token")
        deadline = @expires_at
        refresh_locked(nil) if deadline && @clock.now >= deadline
        response = resource(method, url, headers, body)
        if response.status == 401 && tokens.key?("refresh_token") &&
           response.values("www-authenticate").any? do |field|
             challenge?(field, tokens.fetch("token_type"), "invalid_token")
           end
          refresh_locked(nil)
          response = resource(method, url, headers, body)
        end
        response
      end

      def clear_session
        @tokens = @subject = @expires_at = nil
        begin
          @token_storage.clear
        ensure
          begin
            @refresh_storage&.clear
          ensure
            @pending&.clear
          end
        end
      end

      def revoke_on_logout(refresh)
        return unless refresh

        fixed = @fixed
        available = fixed ? fixed.key?("revocation") : metadata.key?("revocation_endpoint")
        return warn "Skipped refresh token revocation during sign-out: no revocation endpoint" unless available

        post("revocation", { "token" => refresh.expose, "token_type_hint" => "refresh_token" })
      rescue StandardError
        nil
      end

      def logout_redirect(id_token, target)
        uri = endpoint(url_for("end_session"))
        params = URI.decode_www_form(uri.query.to_s).reject do |pair|
          %w[id_token_hint post_logout_redirect_uri].include?(pair.first)
        end
        params << ["id_token_hint", id_token.expose] if id_token
        params << ["post_logout_redirect_uri", target] if target && !target.empty?
        uri.query = URI.encode_www_form(params) unless params.empty? && !uri.query
        Secret.new(uri.to_s)
      rescue StandardError
        nil
      end

      def session_snapshot
        current = @tokens
        return SIGNED_OUT unless current

        deadline = @expires_at
        remaining = deadline && [(deadline - @clock.now).ceil, 0].max
        remaining = 0 unless current["access_token"]
        return SIGNED_OUT if remaining&.zero? && !current["refresh_token"]

        # @type var snapshot: session_state
        snapshot = { authenticated: true, user: remaining&.zero? ? nil : resolve_user,
                     session_expires_in: remaining, logout_url: nil }
        snapshot.freeze
      end

      def resolve_user
        return unless @tokens && tokens["access_token"]

        id = tokens["id_token"]
        if id
          subject = verify_id(id.expose, nil, nil)
          raise TransportError, "unexpected ID subject" if @subject && @subject != subject

          return UniqueMembers.object(Crypto.decode(id.expose.split(".").fetch(1)))
        end
        fixed = @fixed
        uri = fixed ? fixed["userinfo"] : metadata["userinfo_endpoint"]
        return unless uri

        data = object(request_locked("GET", endpoint(uri).to_s, [], ""))
        unless data["sub"].is_a?(String) && !data["sub"].empty? && (!@subject || data["sub"] == @subject)
          raise TransportError, "unexpected UserInfo subject"
        end

        data
      end

      def pending_storage
        @pending || raise(ArgumentError, "configure auth_request_storage for browser sign-in")
      end

      def refresh_storage
        @refresh_storage || raise(ArgumentError, "configure refresh_token_storage for sign-in")
      end

      def restore_session
        bundle = @token_storage.get
        refresh = @refresh_storage&.get
        return unless bundle || refresh

        raise ArgumentError, "invalid stored refresh token" if refresh && !(refresh.is_a?(Secret) && !refresh.expose.empty?)
        if @proof_key || (bundle && bundle.token_type != "Bearer")
          raise ArgumentError, "cannot restore a session without its original proof key"
        end

        @expires_at = bundle&.expires_at
        @subject = bundle&.subject
        @tokens = { "access_token" => bundle&.access_token, "token_type" => bundle&.token_type,
                    "scope" => bundle&.scope, "id_token" => bundle&.id_token, "expires_at" => @expires_at&.to_i,
                    "refresh_token" => refresh }.compact.freeze
      end

      def persist_session(bundle, refresh)
        storage = refresh_storage
        begin
          refresh ? storage.set(refresh) : storage.clear
          @token_storage.set(bundle)
        rescue StandardError
          @tokens = @subject = @expires_at = nil
          begin
            storage.clear
          ensure
            @token_storage.clear
          end
          raise
        end
      end

      def tokens
        @tokens || raise(ArgumentError, "no active tokens")
      end

      def refresh_locked(scope)
        credential = @tokens&.fetch("refresh_token", nil) || raise(Error.upstream(code: "invalid_grant"))
        form = { "grant_type" => "refresh_token", "refresh_token" => credential.expose }
        form["scope"] = Scope.parse(scope.to_s).to_s if scope
        grant(form, refreshing: true)
      rescue Error => e
        if e.upstream? && e.code == "invalid_grant"
          clear_session
          @events << { type: :logged_out, reason: :invalid_grant }
        end
        raise
      end

      def at_origin(uri, origin)
        target = endpoint(origin)
        raise ArgumentError, "expected an origin" if target.query || !["", "/"].include?(target.path)

        target.path = uri.path
        target.query = uri.query
        target
      end

      def endpoint(value)
        raise ArgumentError, "missing endpoint" unless value.is_a?(String) && !value.empty?

        uri = URI.parse(value)
        unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && !uri.fragment && (@insecure || uri.scheme == "https")
          raise ArgumentError, "invalid endpoint"
        end

        uri
      rescue URI::InvalidURIError
        raise ArgumentError, "invalid endpoint", cause: nil
      end

      def metadata
        return {} if @fixed

        @cache.resolve(@issuer) do
          uri = endpoint(@issuer)
          path = uri.path.to_s.delete_suffix("/")
          uri.path = "/.well-known/oauth-authorization-server#{path}"
          response = get(uri.to_s)
          response = get("#{@issuer.delete_suffix('/')}/.well-known/openid-configuration") if response.status == 404
          data = object(response)
          raise TransportError, "discovery issuer mismatch" unless data["issuer"] == @issuer

          data
        end.metadata
      end

      def url_for(name)
        fixed = @fixed
        value = if fixed
                  fixed.fetch(name)
                else
                  metadata.fetch(name == "jwks" ? "jwks_uri" : "#{name}_endpoint")
                end
        endpoint(value).to_s
      end

      def get(url, max_bytes: 65_536)
        @transport.call(Request.new(method: "GET", url: url), timeout: @timeout, max_bytes: max_bytes)
      end

      def object(reply)
        text = reply.body.dup.force_encoding("UTF-8")
        raise TransportError, "invalid encoding" unless text.valid_encoding?

        data = JSON.parse(text, object_class: UniqueMembers, allow_duplicate_key: false, freeze: true, max_nesting: 64)
        raise TransportError, "invalid response" unless data.is_a?(Hash)

        unless reply.status.between?(200, 299)
          raise Error.upstream(code: data["error"]) if data["error"].is_a?(String)

          raise TransportError, "endpoint failed"
        end
        raise TransportError, "unexpected error member" if data.key?("error")

        data
      rescue JSON::ParserError
        raise TransportError, "invalid JSON response", cause: nil
      end

      def post(name, params)
        url = url_for(name)
        # @type var headers: headers
        headers = [["content-type", "application/x-www-form-urlencoded"]]
        secret = @secret
        if secret && @auth == "client_secret_basic"
          headers << ["authorization", Basic.encode(@id, secret)]
        else
          params["client_id"] = @id
          params["client_secret"] = secret.expose if secret
        end
        reply = send_request("POST", url, headers, URI.encode_www_form(params), nil)
        return {} if name == "revocation" && reply.status.between?(200, 299)

        object(reply)
      end

      def wrap(data, keys)
        data.to_h do |key, value|
          if keys.include?(key)
            raise TransportError, "invalid credential" unless value.is_a?(String) && !value.empty?

            value = Secret.new(value)
          end
          [key, value]
        end.freeze
      end

      def check_credential(value)
        raise ArgumentError, "expected a nonempty secret" unless value.is_a?(Secret) && !value.expose.empty?
      end

      def take_pending(storage, state)
        check_credential(state)
        pending = storage.take(state)
        raise ArgumentError, "invalid authorization state" unless pending && @clock.now < pending.fetch(:created_at) + 600

        pending
      end

      def exchange_code(code, pending, redirect, max_age)
        verifier = pending.fetch(:code_verifier)
        check_credential(verifier)
        exchange_tokens({ "grant_type" => "authorization_code", "code" => code.expose,
                          "code_verifier" => verifier.expose, "redirect_uri" => redirect },
                        nonce: pending[:nonce], max_age: pending.fetch(:max_age, max_age))
      end

      def grant(params, refreshing: false)
        commit_exchange(exchange_tokens(params, subject: refreshing ? @subject : nil), refreshing: refreshing)
      end

      def commit_exchange(exchange, refreshing: false)
        bundle = exchange.fetch(:tokens)
        refresh = exchange[:refresh_token]
        refresh ||= tokens.fetch("refresh_token") if refreshing
        persist_session(bundle, refresh)
        @expires_at = bundle.expires_at
        @subject = bundle.subject
        result = exchange.fetch(:raw).dup
        result["refresh_token"] = refresh if refresh
        result["expires_at"] = @expires_at.to_i if @expires_at
        revived = refreshing && !@tokens&.key?("access_token")
        @tokens = result.freeze
        @events << { type: :token_refreshed, tokens: bundle } if refreshing
        @events << { type: :authenticated, tokens: bundle } if !refreshing || revived
        result
      end

      def exchange_tokens(params, subject: nil, nonce: nil, max_age: nil)
        data = post("token", params)
        type = data["token_type"]
        unless data.key?("access_token") && type.is_a?(String) && type.casecmp?(@proof_key ? "DPoP" : "Bearer")
          raise TransportError, "invalid token response"
        end
        if data.key?("expires_in") && !(data["expires_in"].is_a?(Integer) && data["expires_in"] >= 0)
          raise TransportError, "invalid expiry"
        end
        raise TransportError, "invalid token scope" if data.key?("scope") && !data["scope"].is_a?(String)

        Scope.parse(data["scope"]) if data["scope"] && !data["scope"].empty?
        wrapped = wrap(data, %w[access_token refresh_token id_token])
        raise Error.upstream(code: "login_required") if !max_age.nil? && !data.key?("id_token")
        raise TransportError, "missing ID token" if nonce && !data.key?("id_token")

        if data.key?("id_token")
          verified = verify_id(data.fetch("id_token"), nonce, max_age)
          raise TransportError, "subject changed" if subject && subject != verified

          subject = verified
        end
        expiry = data["expires_in"] && (@clock.now + data["expires_in"])
        bundle = TokenBundle.new(access_token: wrapped.fetch("access_token"), token_type: type,
                                 scope: wrapped["scope"], id_token: wrapped["id_token"], subject: subject,
                                 expires_at: expiry)
        raw = wrapped.slice("access_token", "token_type", "refresh_token", "id_token", "expires_in", "scope").freeze
        # @type var result: exchange_result
        result = { tokens: bundle, refresh_token: wrapped["refresh_token"], raw: raw }
        result.freeze
      end

      def checked_id_token_algorithms(names)
        supported = DEFAULT_ID_TOKEN_ALGORITHMS + JwsKey::ML.keys
        unless names.is_a?(Array) && names.any? && (names - supported).empty?
          raise ArgumentError, "id_token_algorithms must name one or more of #{supported.join(', ')}"
        end

        names.each { |name| JwsKey.from_seed("\0" * 32, name) if JwsKey::ML.key?(name) }
        names.map { |name| name.dup.freeze }.freeze
      end

      def verify_id(token, nonce, max_age)
        raise TransportError, "invalid ID token" unless token.bytesize <= 16_384

        header = JSON.parse(Crypto.decode(token.partition(".").first), object_class: UniqueMembers,
                                                                       allow_duplicate_key: false)
        algorithm = header.fetch("alg")
        raise TransportError, "invalid signing algorithm" unless @id_token_algorithms.include?(algorithm)

        keys = id_token_key_set(header["kid"])

        # @type var claims: document?
        claims = nil
        keys.each do |key|
          next unless key.is_a?(Hash) && (!header.key?("kid") || key["kid"] == header["kid"])

          claims = Jwt.verify(token, key: key, algorithm: algorithm, clock: @clock,
                                     skew_seconds: DEFAULTS.fetch("id_token_clock_tolerance"))
          break if claims
        end
        raise TransportError, "ID token issuer does not match the configured issuer" if claims && claims["iss"] != @issuer
        unless claims && claims["exp"].is_a?(Numeric) && claims["iat"].is_a?(Numeric) &&
               claims["sub"].is_a?(String) && !claims["sub"].empty?
          raise TransportError, "invalid ID token"
        end

        latest = @clock.now.to_i + DEFAULTS.fetch("id_token_clock_tolerance")
        raise TransportError, "ID token is not valid yet. Check the client and provider clocks." if claims["iat"] > latest

        if claims.key?("nbf")
          raise TransportError, "invalid not-before time" unless claims["nbf"].is_a?(Numeric)
          unless claims["nbf"] <= latest
            raise TransportError,
                  "ID token is not valid yet. Check the client and provider clocks."
          end
        end

        audiences = Array(claims["aud"])
        unless audiences.include?(@id) && audiences.all?(String) &&
               ((!claims.key?("azp") && audiences.size == 1) || claims["azp"] == @id)
          raise TransportError, "invalid audience"
        end
        raise TransportError, "invalid nonce" if nonce && nonce != claims["nonce"]

        unless max_age.nil?
          at = claims["auth_time"]
          now = @clock.now.to_i
          unless max_age.is_a?(Integer) && max_age >= 0 && at.is_a?(Integer) &&
                 at.between?(now - (max_age.zero? ? 600 : max_age), now + 120)
            raise Error.upstream(code: "login_required")
          end
        end

        claims.fetch("sub")
      rescue JSON::ParserError, KeyError, ArgumentError, TypeError, NoMethodError
        raise TransportError, "invalid ID token", cause: nil
      end

      def resource(method, url, headers, body)
        credential = tokens.fetch("access_token")
        scheme = @proof_key ? "DPoP" : "Bearer"
        fields = headers.reject { |name, _| %w[authorization dpop].include?(name.downcase) }
        fields << ["authorization", "#{scheme} #{credential.expose}"]
        send_request(method, url, fields, body, credential)
      end

      def send_request(method, url, headers, body, access)
        uri = endpoint(url)
        origin = "#{uri.scheme}://#{uri.host}:#{uri.port}"
        key = @proof_key
        2.times do |attempt|
          fields = headers.dup
          if key
            fields << ["dpop",
                       Dpop.proof(key: key, method: method, url: url, nonce: @nonces[origin], access_token: access,
                                  clock: @clock).expose]
          end
          request = Request.new(method: method, url: url, headers: fields, body: body)
          reply = @transport.call(request, timeout: @timeout)
          nonce = reply.header("dpop-nonce")
          return reply unless key && nonce && !nonce.empty?

          @nonces.delete(origin)
          @nonces.shift if @nonces.size >= 100
          @nonces[origin] = nonce
          return reply unless attempt.zero? && [400, 401].include?(reply.status)
          return reply unless nonce_challenge?(reply, access)
        end
        raise TransportError, "nonce retry exhausted"
      end

      def nonce_challenge?(reply, access)
        return reply.values("www-authenticate").any? { |field| challenge?(field, "DPoP", "use_dpop_nonce") } if access

        data = JSON.parse(reply.body, object_class: UniqueMembers, allow_duplicate_key: false)
        data.is_a?(Hash) && data["error"] == "use_dpop_nonce"
      rescue JSON::ParserError
        false
      end

      def id_token_key_set(kid)
        uri = url_for("jwks")
        cache = (@id_token_keys ||= IdTokenKeys.new(@clock))
        keys = cache.fetch(uri) { fetch_key_set(uri) }
        return keys unless kid && keys.none? { |key| key.is_a?(Hash) && key["kid"] == kid }

        cache.fetch(uri, refetch: true) { fetch_key_set(uri) }
      end

      def fetch_key_set(uri)
        keys = object(get(uri, max_bytes: 262_144)).fetch("keys")
        raise TransportError, "invalid key set" unless keys.is_a?(Array)

        keys
      end

      def challenge?(field, scheme, error)
        selected = false
        unquoted = field.gsub(/"(?:[^"\\]|\\.)*"/) { |value| value == %("#{error}") ? error : "..." }
        return false if unquoted.include?('"')

        unquoted.split(",").any? do |part|
          value = part.strip
          match = /\A([^\s=]+)\s+(?!\s*=)(.*)\z/.match(value)
          if match
            selected = scheme.casecmp?(match[1].to_s)
            value = match[2].to_s
          end
          selected && /\A[eE][rR][rR][oO][rR]\s*=\s*#{Regexp.escape(error)}\z/.match?(value)
        end
      end
    end
  end
end
