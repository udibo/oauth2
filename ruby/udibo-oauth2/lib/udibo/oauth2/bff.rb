# frozen_string_literal: true

module Udibo
  module OAuth2
    # Serve same-origin browser routes with server-side OAuth credentials.
    class Bff
      # Browser request fields eligible for forwarding to the configured API.
      DEFAULT_PROXY_FORWARD_HEADERS = %w[accept accept-language content-language content-type if-match
                                         if-modified-since if-none-match if-unmodified-since range user-agent
                                         baggage traceparent tracestate x-request-id].freeze

      CONFIG = PROTOCOL.fetch("bff")
      ROUTES = %i[login callback session logout backchannel].freeze
      Session = Data.define(:client, :user, :sub, :sid, :created)
      ERRORS = %w[invalid_request unauthorized_client access_denied unsupported_response_type invalid_scope
                  server_error temporarily_unavailable login_required consent_required interaction_required
                  account_selection_required request_not_supported request_uri_not_supported invalid_target].freeze
      HOP = %w[connection keep-alive proxy-authenticate proxy-authorization te trailer transfer-encoding upgrade
               host content-length cookie set-cookie authorization dpop x-csrf forwarded via].freeze
      MAX_RECORDED_SESSION_ID_LENGTH = 512
      RECORDED_SESSION = ".s~"
      private_constant :CONFIG, :ROUTES, :Session, :ERRORS, :HOP, :MAX_RECORDED_SESSION_ID_LENGTH, :RECORDED_SESSION

      # Use a fixed public origin for callback URLs, cookie keys and logout checks. ID and logout
      # tokens may use the algorithms in id_token_algorithms, as DirectClient takes them.
      # @example
      #   Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
      def initialize(origin:, issuer:, client_id:, client_secret: nil, scope: nil, api_upstream: nil, api_prefix: "/api",
                     paths: {}, csrf_header: CONFIG.fetch("csrf_header"), csrf_value: nil, replay_store: nil,
                     forward_headers: DEFAULT_PROXY_FORWARD_HEADERS,
                     default_return_to: "/", max_return_to_length: DEFAULT_MAX_RETURN_TO_LENGTH,
                     refresh_skew_seconds: 60,
                     rp_initiated_logout: CONFIG.fetch("rp_initiated_logout"),
                     secure: true, same_site: CONFIG.fetch("session_cookie_same_site"),
                     csrf: CONFIG.fetch("csrf_enabled"), cookie_secret: nil, session_store: nil,
                     cookie_max_age: DEFAULT_SESSION_MAX_AGE_MS / 1000, max_pending: 3,
                     auth_request_storage: nil, backchannel_logout: nil, resolve_user: nil, on_callback_error: nil,
                     id_token_algorithms: DirectClient::DEFAULT_ID_TOKEN_ALGORITHMS,
                     clock: Clock.new, transport: nil,
                     allow_insecure_endpoints: false)
        uri = URI.parse(origin)
        unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && !uri.query && !uri.fragment &&
               uri.path.to_s.empty? && (allow_insecure_endpoints || uri.scheme == "https")
          raise ArgumentError, "invalid BFF origin"
        end
        raise ArgumentError, "invalid return path" unless Browser.local_path?(default_return_to)
        raise ArgumentError, "invalid prefix" unless Browser.local_path?(api_prefix)
        raise ArgumentError, "invalid SameSite" unless %w[Strict Lax None].include?(same_site)
        raise ArgumentError, "backchannel logout requires server sessions" if cookie_secret && backchannel_logout

        unless [secure, csrf, rp_initiated_logout].all? { |v| [true, false].include?(v) }
          raise ArgumentError, "invalid browser policy"
        end
        raise ArgumentError, "invalid refresh skew" unless refresh_skew_seconds.is_a?(Integer) && refresh_skew_seconds >= 0

        @paths = resolve_paths(paths)
        unless csrf_header.is_a?(String) && /\A[xX]-[A-Za-z0-9_-]+\z/.match?(csrf_header) &&
               !csrf_header.downcase.start_with?("x-forwarded-")
          raise ArgumentError, "invalid CSRF header"
        end
        if !csrf_value.nil? && (!csrf_value.is_a?(Secret) || csrf_value.expose.empty?)
          raise ArgumentError,
                "invalid CSRF value"
        end

        @csrf_header = csrf_header.downcase.freeze
        @csrf_value = csrf_value
        @clock = clock
        @origin = origin.dup.freeze
        @prefix = api_prefix.delete_suffix("/").freeze
        @upstream = api_upstream&.dup&.freeze
        raise ArgumentError, "expected an array of header names" unless forward_headers.is_a?(Array)

        @forward = forward_headers.map do |name|
          unless name.is_a?(String) && name.ascii_only? && /\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\z/.match?(name)
            raise ArgumentError, "invalid proxy header name"
          end

          name.downcase.freeze
        end.uniq.freeze
        OAuth2.safe_return_to(nil, max_length: max_return_to_length)
        @max_return_to_length = max_return_to_length
        @default = default_return_to.dup.freeze
        @scope = scope&.dup&.freeze
        @secure = secure
        @site = same_site.dup.freeze
        @csrf = csrf
        @skew = refresh_skew_seconds
        @rp = rp_initiated_logout
        @on_callback_error = on_callback_error
        @resolver = resolve_user
        @back = backchannel_logout&.dup&.freeze
        raise ArgumentError, "back-channel logout requires replay protection" if @back && @back.fetch("replay", true) != true

        @replay = replay_store || MemoryDpopReplayStore.new(clock: clock, max_entries: 50_000)
        if cookie_secret
          @cookies = BrowserCookies.new(secret: cookie_secret, context: "#{origin}:#{issuer}:#{client_id}", clock: clock,
                                        max_age: cookie_max_age, max_pending: max_pending)
        end
        raise ArgumentError, "conflicting session stores" if session_store && cookie_secret

        @sessions = session_store || MemorySessionStore.new(clock: clock)
        if @back && !Bff.supports_backchannel_logout?(@sessions)
          raise ArgumentError, "session store must support back-channel logout"
        end

        @session_age = @cookies&.max_age || @sessions.max_age
        raise ArgumentError, "invalid session lifetime" unless @session_age.is_a?(Integer) && @session_age.positive?

        if auth_request_storage && (cookie_secret || !auth_request_storage.respond_to?(:call))
          raise ArgumentError, "expected a request factory with server-side storage"
        end

        @pending = auth_request_storage || MemoryBrowserRequests.new(clock: clock)
        @issuer = issuer.dup.freeze
        @client_id = client_id.dup.freeze
        @settings = { client_secret: client_secret,
                      clock: clock, allow_insecure_endpoints: allow_insecure_endpoints,
                      transport: transport || NetHttpTransport.new,
                      discovery_cache: MemoryDiscoveryCache.new(clock: clock),
                      id_token_keys: IdTokenKeys.new(clock), id_token_algorithms: id_token_algorithms,
                      redirect_uri: origin + @paths.fetch(:callback) }.freeze
        @verifier = new_client
      end

      # Check the optional session-store operation before enabling back-channel logout.
      # @example
      #   Udibo::OAuth2::Bff.supports_backchannel_logout?(Udibo::OAuth2::MemorySessionStore.new)
      def self.supports_backchannel_logout?(store)
        store.respond_to?(:logout)
      end

      # Application-local paths, also used to construct the OAuth redirect URI.
      # @example
      #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
      #   app.paths.fetch(:callback)
      attr_reader :paths

      # The clock shared with the session store and test fixtures.
      # @example
      #   Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web").clock
      attr_reader :clock

      # The active storage adapter. Treat access to it as privileged.
      # @example
      #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
      #   app.session_store.max_age
      def session_store
        @cookies || @sessions
      end

      # Name of the browser credential, including the secure prefix when enabled.
      # @example
      #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
      #   app.session_cookie_name
      def session_cookie_name
        cookie_name("session")
      end

      # Keep browser sessions, pending requests and keys out of logs.
      # @example
      #   Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web").inspect
      def inspect
        "#<Udibo::OAuth2::Bff>"
      end

      # Protect a local endpoint. An explicit Bearer header takes precedence.
      # Cookie credentials require the configured CSRF header even on GET.
      # The application block sees the verified token and the original request
      # remains unchanged. Return a response from the block.
      # @example
      #   api = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
      #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
      #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://app.example/articles")
      #   app.protect(request, resource_server: api) { |_token| Udibo::OAuth2::Response.new(status: 204) }
      def protect(request, resource_server:, required_scope: nil, &)
        fields = request.values("authorization")
        if fields.size > 1 || fields.first.to_s.match?(/\A *Bearer +\S/i)
          return resource_server.protect(request, required_scope: required_scope, &)
        end

        id = Browser.cookie(request.values("cookie").join("; "), session_cookie_name)
        return csrf_header_error if @csrf && !id.to_s.empty? && !valid_csrf?(request)

        session = lookup(id)
        # @type var headers: headers
        headers = []
        if session
          access = with_client(id, session) { |client| client.current_access_token(@skew) }
          headers << ["authorization", "Bearer #{access.expose}"]
        end
        local = Request.new(method: request.method, url: request.url, headers: headers)
        reply = resource_server.protect(local, required_scope: required_scope, &)
        return reply unless session && @cookies

        updated = cookie("session", save(session), @session_age)
        Response.new(status: reply.status, headers: reply.headers + [updated], body: reply.body)
      rescue StandardError => e
        return signed_out if e.is_a?(Error) && e.upstream? && e.code == "invalid_grant"

        HttpBoundary.failure(e, format: :problem_details)
      end

      # Route a browser request. Unknown paths return 404.
      # @example
      #   app = Udibo::OAuth2::Bff.new(origin: "https://app.example", issuer: "https://issuer.example", client_id: "web")
      #   app.call(Udibo::OAuth2::Request.new(method: "GET", url: "https://app.example/auth/session"))
      def call(request)
        target = URI.parse(request.url)
        path = target.path.to_s
        params = if [@paths.fetch(:login), @paths.fetch(:callback), @paths.fetch(:logout)].include?(path)
                   HttpBoundary.parameters(target.query.to_s)
                 else
                   {} # : parameters
                 end
        header = request.values("cookie").join("; ")
        id = Browser.cookie(header, cookie_name("session"))
        pending = Browser.cookie(header, cookie_name("login_state"))
        return login(request, params, pending, id) if path == @paths.fetch(:login) && request.method == "GET"
        return callback(request, params, pending, id) if path == @paths.fetch(:callback) && request.method == "GET"
        return backchannel(request) if path == @paths.fetch(:backchannel) && @back && request.method == "POST"

        logout = path == @paths.fetch(:logout) && %w[POST GET].include?(request.method)
        session_route = path == @paths.fetch(:session) && request.method == "GET"
        proxy = @upstream && (path == @prefix || path.start_with?("#{@prefix}/"))
        return Response.new(status: 404) unless logout || session_route || proxy

        missing = !id.to_s.empty? && !valid_csrf?(request)
        if @csrf && (logout && request.method == "GET" ? !same_origin?(request) : missing)
          return csrf_header_error unless logout && request.method == "GET"

          return HttpBoundary.json({ "error" => "csrf_validation_failed" }, status: 403)
        end

        session = lookup(id)
        return sign_out(request, params, id, session) if logout
        return session_info(session) if session_route
        return signed_out unless session

        forward(request, id, session)
      rescue URI::InvalidURIError, ArgumentError
        invalid
      rescue StandardError => e
        HttpBoundary.failure(e, format: :problem_details)
      end

      private

      def resolve_paths(paths)
        raise ArgumentError, "unknown BFF route" unless paths.is_a?(Hash) && (paths.keys - ROUTES).empty?

        result = ROUTES.to_h do |route|
          path = paths.fetch(route) { CONFIG.fetch("#{route}_path") }
          unless path.is_a?(String) && Browser.local_path?(path) && !path.match?(/[?#]/) && URI.parse(path).path == path
            raise ArgumentError, "invalid BFF route"
          end

          Browser.check_path(path)
          [route, path.dup.freeze]
        end
        raise ArgumentError, "duplicate BFF route" unless result.values.uniq.size == ROUTES.size

        result.freeze
      rescue URI::InvalidURIError
        raise ArgumentError, "invalid BFF route"
      end

      def csrf_header_error
        guide = "https://www.udibo.com/docs/oauth2/ruby/guides/add-sign-in"
        body = {
          "error" => "csrf_validation_failed",
          "error_description" => "Send the #{@csrf_header} header. See #{guide}"
        }
        HttpBoundary.json(body, status: 403)
      end

      def valid_csrf?(request)
        fields = request.values(@csrf_header)
        return false unless fields.size == 1

        presented = fields.fetch(0)
        expected = @csrf_value
        expected ? expected.matches?(presented) : !presented.strip.empty?
      end

      def new_client
        BrowserClient.new(auth_request_storage: MemoryAuthRequestStorage.new(clock: @clock),
                          refresh_token_storage: MemoryRefreshTokenStorage.new,
                          issuer: @issuer, client_id: @client_id, **@settings)
      end

      def invalid
        HttpBoundary.json({ "error" => "invalid_request" }, status: 400)
      end

      def cookie_name(kind)
        name = CONFIG.fetch("#{kind}_cookie")
        @secure ? name : name.delete_prefix("__Host-")
      end

      def cookie(kind, value, ttl)
        attrs = ["#{cookie_name(kind)}=#{value}", "Path=/", "Max-Age=#{ttl}", "HttpOnly",
                 "SameSite=#{kind == 'session' ? @site : CONFIG.fetch('login_state_cookie_same_site')}"]
        attrs << "Secure" if @secure
        ["set-cookie", attrs.join("; ")]
      end

      def redirect(target, cookies, status: 302)
        # @type var fields: headers
        fields = [["location", target], %w[cache-control no-store]]
        Response.new(status: status, headers: fields + cookies)
      end

      def return_to(params)
        OAuth2.safe_return_to(params["return_to"], @default, max_length: @max_return_to_length)
      end

      def login(request, params, value, id)
        key, recorded = login_state(value)
        client = new_client
        url, state, record = client.begin_login(@scope, return_to(params))
        if (cookies = @cookies)
          records = cookies.pending(key && Secret.new(key))
          records[state] = record
          key = cookies.seal_pending(records, keep: state).expose
        else
          pending = { created_at: Time.at(Rational(record.fetch("createdAt"), 1000)),
                      code_verifier: Secret.new(record.fetch("codeVerifier")),
                      return_to: record["returnTo"], max_age: record["maxAge"] }
          replaced = recordable(id)
          pending[:replaces_session] = replaced if replaced
          key = @pending.call(request).save(key && Secret.new(key), Secret.new(state), pending).expose
        end
        redirect(url, [cookie("login_state", with_recorded(key.to_s, recorded), 600)])
      end

      def recordable(id)
        return unless id&.valid_encoding? && id.size.between?(1, MAX_RECORDED_SESSION_ID_LENGTH)

        Secret.new(id) unless Secret.placeholder?(id)
      end

      # The browser keeps a Strict session cookie off the cross-site callback. While other sign-ins are
      # pending, the login-state cookie names the session the last callback opened, for the next to replace.
      def login_state(value)
        key, mark, encoded = value.to_s.rpartition(RECORDED_SESSION)
        return [value, nil] if mark.empty?

        [key, recordable(Crypto.decode(encoded).force_encoding("UTF-8"))]
      rescue ArgumentError
        [value, nil]
      end

      def with_recorded(key, session)
        session ? "#{key}#{RECORDED_SESSION}#{Crypto.base64url(session.expose)}" : key
      end

      def consume(request, key, state)
        return unless key && state && !state.empty?

        if (cookies = @cookies)
          records = cookies.pending(key && Secret.new(key))
          row = records.delete(state)
          return unless row && @replay.spend("state:#{OpenSSL::Digest::SHA256.hexdigest(state)}",
                                             expires_at: @clock.now + 600)

          return [row, records.empty? ? "" : cookies.seal_pending(records).expose]
        end
        result = @pending.call(request).take(Secret.new(key), Secret.new(state))
        return unless result

        pending, remaining = result
        row = { "createdAt" => (pending.fetch(:created_at).to_r * 1000).to_i,
                "codeVerifier" => pending.fetch(:code_verifier).expose,
                "returnTo" => pending[:return_to], "maxAge" => pending[:max_age],
                "replacesSession" => pending[:replaces_session] }
        [row, remaining ? key : ""]
      end

      def callback(request, params, key, old_id)
        outcome = complete_callback(request, params, key, old_id)
        return outcome if outcome.is_a?(Response)

        handler = @on_callback_error
        return handler.call(request, outcome) if handler

        HttpBoundary.json({ "error" => outcome.code }, status: outcome.code == "server_error" ? 500 : 400)
      end

      def complete_callback(request, params, value, old_id)
        key, recorded = login_state(value)
        state = params["state"]
        record, remaining = consume(request, key, state)
        return Error.upstream(code: "invalid_request") unless record && remaining

        begin
          @verifier.verify_authorization_response_issuer(params)
        rescue ArgumentError => e
          return Error.upstream(code: "invalid_request", cause: e)
        end
        if params.key?("error")
          code = params["error"]
          return Error.upstream(code: ERRORS.include?(code) ? code : "invalid_request")
        end
        return Error.upstream(code: "invalid_request") if params["code"].to_s.empty?

        client = new_client
        begin
          claims = client.complete(request.url, state, record)
        rescue TransportError => e
          return Error.upstream(code: "invalid_grant", cause: e)
        end
        user = @resolver ? @resolver.call(claims) : claims
        sid = claims["sid"] && Secret.new(claims["sid"])
        profile = SessionRecord.snapshot({ user: user, sid: sid })
        session = Session.new(client, profile[:user], claims["sub"], sid, @clock.now)
        id = replace([old_id, record["replacesSession"]&.expose, recorded&.expose], session)
        opened = recordable(id) if @site == "Strict" && !@cookies && !remaining.empty?
        redirect(@origin + OAuth2.safe_return_to(record["returnTo"], @default, max_length: @max_return_to_length),
                 [cookie("login_state", with_recorded(remaining, opened), remaining.empty? ? 0 : 600),
                  cookie("session", id, @session_age)])
      rescue Error => e
        code = e.upstream? && %w[invalid_grant login_required].include?(e.code) ? e.code : "server_error"
        Error.upstream(code: code, cause: e)
      rescue StandardError => e
        Error.upstream(code: "server_error", cause: e)
      end

      def replace(ids, session)
        replaced = ids.compact.reject(&:empty?).uniq
        replaced.each { |old| @sessions.destroy(Secret.new(old)) } unless @cookies
        save(session)
      end

      def save(session)
        row = session.client.snapshot.merge(created_at: session.created, user: session.user, sid: session.sid)
        cookies = @cookies
        return cookies.create(row).expose if cookies

        @sessions.create(row).expose
      end

      def lookup(id)
        return if id.to_s.empty?

        key = Secret.new(id.to_s)
        cookies = @cookies
        row = cookies ? cookies.read(key) : @sessions.read(key)
        return unless row && (!row[:iss] || row[:iss] == @issuer)

        Session.new(new_client.resume(row), row[:user], row[:sub], row[:sid], row.fetch(:created_at))
      end

      def session_info(session)
        user = session&.user
        sid = session&.sid
        user = user.merge("sid" => sid.expose) if sid && user.is_a?(Hash) && user["sid"].equal?(sid)
        result = { "isAuthenticated" => !session.nil?, "user" => user }
        expires = session&.client&.remaining
        result["sessionExpiresIn"] = [expires, 0].max if expires
        HttpBoundary.json(result)
      end

      def same_origin?(request)
        site = request.header("sec-fetch-site")
        return %w[same-origin none].include?(site) if site

        origin = request.header("origin")
        return origin == @origin if origin

        request.header("referer").to_s.start_with?("#{@origin}/")
      end

      def sign_out(request, params, id, session)
        target = @origin + return_to(params)
        if @cookies || !session
          target = logout_target(request, session, target)
        else
          key = Secret.new(id.to_s)
          @sessions.with_refresh_lock(key) do
            current = lookup(id)
            @sessions.destroy(key)
            target = logout_target(request, current, target)
          end
        end
        redirect(target, [cookie("session", "", 0)], status: request.method == "POST" ? 303 : 302)
      end

      def logout_target(request, session, target)
        return target unless session || (@rp && (!@csrf || same_origin?(request)))

        (session&.client || new_client).sign_out(target, @rp)
      end

      def signed_out
        HttpBoundary.json({ "error" => "invalid_token" }, status: 401, headers: [cookie("session", "", 0)])
      end

      def backchannel(request)
        params = HttpBoundary.form(request, @back.fetch("max_body_bytes", 65_536))
        claims = @verifier.logout_claims(params.fetch("logout_token"))
        return invalid unless claims

        sub, sid = claims.values_at("sub", "sid")
        return invalid if !sub && !sid
        return invalid unless [sub, sid].compact.all? { |v| v.is_a?(String) && !v.empty? }
        return invalid if Secret.placeholder?(sid)

        jti = claims["jti"]
        return invalid unless jti.is_a?(String) && !jti.empty?

        key = OpenSSL::Digest::SHA256.hexdigest(JSON.generate([@issuer, @client_id, jti]))
        deadline = Time.at(claims.fetch("exp").ceil) + DEFAULTS.fetch("id_token_clock_tolerance")
        return invalid unless @replay.spend("logout:#{key}", expires_at: deadline)

        store = @sessions # : _LogoutStore
        store.logout(sub: sub, sid: sid)
        HttpBoundary.json({})
      rescue StandardError
        invalid
      end

      def filtered(message)
        names = message.values("connection").join(",").downcase.split(",").map(&:strip)
        # The BFF's origin decides its own CORS policy, not an upstream that reflects an origin.
        prefixes = message.is_a?(Request) ? ["x-forwarded-"] : %w[x-forwarded- access-control-]
        message.headers.reject do |name, _|
          HOP.include?(name) || names.include?(name) || name.start_with?(*prefixes) ||
            (message.is_a?(Request) &&
             (name == @csrf_header || !@forward.include?(name) || %w[accept-encoding cookie2].include?(name)))
        end
      end

      def with_client(id, session)
        return yield session.client if @cookies

        key = Secret.new(id.to_s)
        @sessions.with_refresh_lock(key) do |lease|
          row = @sessions.read(key) || raise(Error.upstream(code: "invalid_grant"))
          client = new_client.resume(row) do |change|
            if change.is_a?(Secret)
              lease.destroy(change)
            else
              lease.update(row.merge(change))
            end
          end
          yield client
        end
      end

      def forward(request, id, session)
        url = Browser.proxy_url(@upstream, request.url, strip_prefix: @prefix)
        reply = with_client(id, session) { |client| client.proxy(request, url, filtered(request), @skew) }
        replaced = %w[location content-location vary cache-control x-content-type-options]
        headers = filtered(reply).reject { |pair| replaced.include?(pair.first) }
        vary = reply.values("vary").join(", ")
        unless vary.downcase.split(",").map(&:strip).intersect?(%w[cookie *])
          vary = [vary, "Cookie"].reject(&:empty?).join(", ")
        end
        headers << ["vary", vary]
        headers.push(["cache-control", "private, no-store"], %w[x-content-type-options nosniff])
        %w[location content-location].each do |name|
          value = reply.header(name)
          mapped = value && mounted_url(url, value)
          headers << [name, mapped] if mapped
        end
        headers << cookie("session", save(session), @session_age) if @cookies
        Response.new(status: reply.status, headers: headers, body: reply.body)
      rescue Error => e
        raise unless e.upstream? && e.code == "invalid_grant"

        signed_out
      end

      def mounted_url(url, value)
        upstream = URI.parse(@upstream)
        destination = URI.join(url, value)
        return unless destination.is_a?(URI::HTTP) && upstream.is_a?(URI::HTTP) && !destination.userinfo &&
                      [destination.scheme, destination.hostname,
                       destination.port] == [upstream.scheme, upstream.hostname, upstream.port]

        root = upstream.path.to_s.delete_suffix("/")
        path = destination.path.to_s
        return unless path == root || path.start_with?("#{root}/")

        Browser.check_path(path)
        mapped = @prefix + path.delete_prefix(root) + (destination.query ? "?#{destination.query}" : "")
        mapped if Browser.local_path?(mapped)
      rescue URI::Error, ArgumentError
        nil
      end
    end
  end
end
