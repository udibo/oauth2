# frozen_string_literal: true

module Udibo
  module OAuth2
    # A server-side client for one user's BFF. Give each user a separate
    # instance. Requests stay on the configured origin and never follow redirects.
    class BffClient
      CONFIG = PROTOCOL.fetch("bff")
      SIGNED_OUT = { authenticated: false, user: nil, session_expires_in: nil, logout_url: nil }.freeze
      RESERVED = %w[host cookie connection content-length transfer-encoding keep-alive te trailer
                    upgrade proxy-connection accept-encoding].freeze
      private_constant :CONFIG, :SIGNED_OUT, :RESERVED

      # Supply an optional wrapped Cookie header from a trusted request.
      # Only the BFF session and pending sign-in cookies are retained.
      # @example
      #   Udibo::OAuth2::BffClient.new(origin: "https://app.example")
      def initialize(origin:, paths: {}, cookie: nil, csrf_header: CONFIG.fetch("csrf_header"),
                     csrf_value: Secret.new("1"), transport: NetHttpTransport.new, timeout_seconds: 10,
                     clock: Clock.new, **removed)
        raise ArgumentError, "unknown keyword. Use timeout_seconds:" unless removed.empty?

        uri = URI.parse(origin)
        unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && !uri.query && !uri.fragment &&
               uri.path.to_s.empty? &&
               (uri.scheme == "https" || %w[localhost 127.0.0.1 ::1].include?(uri.hostname))
          raise ArgumentError, "invalid BFF origin"
        end
        unless /\A[xX]-[a-zA-Z0-9_-]+\z/.match?(csrf_header) && !csrf_header.downcase.start_with?("x-forwarded-") &&
               csrf_value.is_a?(Secret) && !csrf_value.expose.strip.empty?
          raise ArgumentError, "invalid CSRF settings"
        end
        unless (timeout_seconds.is_a?(Integer) || timeout_seconds.is_a?(Float)) &&
               timeout_seconds.finite? && timeout_seconds.positive?
          raise ArgumentError
        end
        raise ArgumentError unless paths.is_a?(Hash) && (paths.keys - %i[session login logout]).empty?

        @origin = origin.dup.freeze
        @routes = %i[session login logout].to_h do |name|
          path = paths.fetch(name) { CONFIG.fetch("#{name}_path") }
          raise ArgumentError unless Browser.local_path?(path) && URI.parse(path).path == path

          Browser.check_path(path)
          [name, (@origin + path).freeze]
        end.freeze
        raise ArgumentError, "duplicate BFF routes" unless @routes.values.uniq.size == 3

        @transport = transport
        @csrf_header = csrf_header.downcase.freeze
        @csrf_value = csrf_value
        @timeout = timeout_seconds
        @clock = clock
        @lock = Mutex.new
        @listeners = []
        @cookies = {}
        @secure = uri.scheme == "https"
        @names = %w[session login_state].map do |kind|
          name = CONFIG.fetch("#{kind}_cookie")
          @secure ? name : name.delete_prefix("__Host-")
        end
        @names.each do |name|
          value = Browser.cookie(cookie&.expose, name)
          @cookies[name] = [Secret.new(value), nil] if value && !value.empty?
        end
      rescue URI::InvalidURIError
        raise ArgumentError, "invalid BFF origin or route", cause: nil
      end

      # Return a login URL for browser navigation.
      # @example
      #   Udibo::OAuth2::BffClient.new(origin: "https://app.example").login(return_to: "/account")
      def login(return_to: nil)
        target(:login, return_to)
      end

      # Read the current session. Failure emits an error and reports signed out.
      # @example
      #   transport = ->(_request, **) { Udibo::OAuth2::Response.new(status: 401) }
      #   Udibo::OAuth2::BffClient.new(origin: "https://app.example", transport: transport).session
      def session
        reply = request(method: "GET", url: @routes.fetch(:session), headers: [%w[accept application/json]])
        return SIGNED_OUT if reply.status == 401
        raise ArgumentError unless reply.status.between?(200, 299)

        read_session(UniqueMembers.object(reply.body))
      rescue StandardError => e
        emit(type: :error, error: Error.upstream(code: "server_error", cause: e))
        SIGNED_OUT
      end
      alias renew_session session

      # Read the user profile from a fresh probe.
      # @example
      #   transport = ->(_request, **) { Udibo::OAuth2::Response.new(status: 401) }
      #   Udibo::OAuth2::BffClient.new(origin: "https://app.example", transport: transport).user
      def user
        session.fetch(:user)
      end

      # End the session by POST. The wrapped redirect may contain an ID token hint.
      # @example
      #   transport = ->(_request, **) { Udibo::OAuth2::Response.new(status: 303, headers: [["location", "/"]]) }
      #   Udibo::OAuth2::BffClient.new(origin: "https://app.example", transport: transport).logout
      def logout(return_to: nil)
        url = target(:logout, return_to)
        reply = request(method: "POST", url: url)
        location = reply.values("location")
        raise Error.upstream(code: "server_error") unless reply.status.between?(300, 399) && location.one?

        destination = URI.join(url, location.fetch(0))
        unless destination.is_a?(URI::HTTP) && !destination.userinfo &&
               (destination.scheme == "https" || same_origin?(destination))
          raise Error.upstream(code: "server_error")
        end

        emit(type: :logged_out, reason: :user)
        Secret.new(destination.to_s)
      rescue URI::Error => e
        raise Error.upstream(code: "server_error", cause: e)
      end

      # Send one same-origin request. A caller may override the default CSRF header.
      # @example
      #   transport = ->(_request, **) { Udibo::OAuth2::Response.new(status: 200) }
      #   client = Udibo::OAuth2::BffClient.new(origin: "https://app.example", transport: transport)
      #   client.request(method: "GET", url: "https://app.example/api/items")
      def request(method:, url:, headers: [], body: "")
        input = Request.new(method: method, url: url, headers: headers, body: body)
        uri = URI.parse(input.url)
        unless same_origin?(uri) && %w[GET HEAD OPTIONS POST PUT PATCH DELETE].include?(method) &&
               input.headers.none? { |name, _| RESERVED.include?(name) }
          raise ArgumentError, "invalid BFF request"
        end

        reply = @lock.synchronize { exchange(input) }
        emit(type: :logged_out, reason: :session_expired) if reply.status == 401
        reply
      end

      # Observe errors and logout. Call the result to unsubscribe.
      # @example
      #   client = Udibo::OAuth2::BffClient.new(origin: "https://app.example")
      #   client.subscribe { |_event| }.call
      def subscribe(&listener)
        raise ArgumentError unless listener

        @lock.synchronize { @listeners << listener unless @listeners.include?(listener) }
        lambda {
          @lock.synchronize { @listeners.delete(listener) }
          nil
        }
      end

      # Observe session changes while the block runs, even when it raises.
      # @example
      #   client = Udibo::OAuth2::BffClient.new(origin: "https://app.example")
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

      def emit(event)
        listeners = @lock.synchronize { @listeners.dup }
        active = Thread.current[:udibo_oauth2_listeners]
        listeners.each do |listener|
          next if active&.include?(listener)

          Thread.current[:udibo_oauth2_listeners] = [*active, listener]
          listener.call(event.freeze)
        rescue StandardError
          next
        ensure
          Thread.current[:udibo_oauth2_listeners] = active
        end
      end

      def target(action, path)
        base = @routes.fetch(action)
        path ? "#{base}?#{URI.encode_www_form('return_to' => path)}" : base
      end

      def same_origin?(uri)
        base = URI.parse(@origin)
        uri.is_a?(URI::HTTP) && !uri.userinfo && !uri.fragment &&
          uri.scheme == base.scheme && uri.host == base.host && uri.port == base.port
      end

      def read_session(data)
        authenticated = data["isAuthenticated"]
        return SIGNED_OUT if authenticated.nil? || authenticated == false

        user, expires, logout = data.values_at("user", "sessionExpiresIn", "logoutUrl")
        raise ArgumentError unless authenticated == true && (user.nil? || user.is_a?(Hash))
        raise ArgumentError unless expires.nil? || expires.is_a?(Integer)
        unless logout.nil? || (logout.is_a?(String) && (Browser.local_path?(logout) || same_origin?(URI.parse(logout))))
          raise ArgumentError
        end

        # @type var snapshot: DirectClient::session_state
        snapshot = { authenticated: true, user: user, session_expires_in: expires, logout_url: logout }
        snapshot.freeze
      end

      def exchange(input)
        fields = input.headers.dup
        fields << [@csrf_header, @csrf_value.expose] unless input.header(@csrf_header)
        fields << ["origin", @origin] unless %w[GET HEAD OPTIONS].include?(input.method) || input.header("origin")
        @cookies.delete_if { |_, (_, expiry)| expiry && expiry <= @clock.now }
        fields << ["cookie", @cookies.map { |name, (value, _)| "#{name}=#{value.expose}" }.join("; ")] unless @cookies.empty?
        request = Request.new(method: input.method, url: input.url, headers: fields, body: input.body)
        reply = @transport.call(request, timeout: @timeout, max_bytes: 65_536)
        raise ResponseTooLarge if reply.body.bytesize > 65_536

        reply.values("set-cookie").each { |field| store_cookie(field) }
        reply
      rescue StandardError => e
        code = e.is_a?(ResponseTooLarge) ? "server_error" : "temporarily_unavailable"
        raise Error.upstream(code: code, cause: e)
      end

      def store_cookie(field)
        pair, *attributes = field.split(";")
        name, _, value = pair.to_s.partition("=")
        return unless @names.include?(name)

        flags = attributes.to_h do |item|
          key, _, content = item.strip.partition("=")
          [key.downcase, content]
        end
        return if flags.key?("domain") || flags["path"] != "/" || @secure != flags.key?("secure")

        age = flags["max-age"]
        return unless age && /\A-?\d{1,12}\z/.match?(age)

        if age.to_i.positive? && !value.empty?
          @cookies[name] = [Secret.new(value), @clock.now + age.to_i]
        else
          @cookies.delete(name)
        end
      end
    end
  end
end
