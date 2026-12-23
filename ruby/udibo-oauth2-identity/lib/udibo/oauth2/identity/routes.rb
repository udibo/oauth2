# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # POST endpoints for browser account forms. Authentication callbacks own
      # application sessions. Mount behind a trusted origin with the Rack adapter.
      class Routes
        # Default full request paths. Supply symbol-keyed overrides when mounting.
        PATHS = { sign_up: "/signup", sign_in: "/signin", request_password_reset: "/password/reset-request",
                  reset_password: "/password/reset", verify_email: "/email/verify" }.freeze

        # Enable sign-in and sign-up with on_authenticated, and verification with session_user_id.
        # Sign-up passes every body member except password to the user store as the profile,
        # unchecked: the store must copy only the fields it expects (never roles or
        # verification flags) and check their types.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(_) {})
        #   Udibo::OAuth2::Identity::Routes.new(service, on_authenticated: ->(_request, _user, _action) {
        #     Udibo::OAuth2::Response.new(status: 204)
        #   })
        def initialize(service, paths: {}, on_authenticated: nil, session_user_id: nil,
                       max_body_bytes: 65_536, csrf: true, allowed_origins: [])
          raise ArgumentError unless max_body_bytes.is_a?(Integer) && max_body_bytes.positive?
          raise ArgumentError unless [true, false].include?(csrf) && allowed_origins.is_a?(Array)
          raise ArgumentError unless paths.is_a?(Hash) && (paths.keys - PATHS.keys).empty?

          @service = service
          @authenticated = on_authenticated
          @session = session_user_id
          @limit = max_body_bytes
          @csrf = csrf
          @origins = allowed_origins.map { |value| origin(value) }.freeze
          routes = PATHS.merge(paths)
          routes.delete(:verify_email) unless session_user_id
          routes.delete(:sign_in) unless on_authenticated
          routes.delete(:sign_up) unless on_authenticated
          @actions = routes.to_h do |action, path|
            raise ArgumentError unless Browser.local_path?(path) && URI.parse(path).path == path

            Browser.check_path(path)
            [path.dup.freeze, action]
          end.freeze
          raise ArgumentError, "duplicate identity route" if @actions.size != routes.size
        rescue URI::InvalidURIError
          raise ArgumentError, "invalid identity route or origin"
        end

        # Handle one request, keeping the application profile string-keyed.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(_) {})
        #   routes = Udibo::OAuth2::Identity::Routes.new(service)
        #   routes.call(Udibo::OAuth2::Request.new(method: "GET", url: "https://app.example/signin"))
        def call(request)
          uri = URI.parse(request.url)
          action = @actions[uri.path.to_s]
          return Response.new(status: 404) unless action
          return Response.new(status: 405, headers: [%w[allow POST]]) unless request.method == "POST"
          return failure("forbidden_origin", 403) if @csrf && !trusted?(request, uri)
          return failure("invalid_request", 413) if request.body.bytesize > @limit

          data = parse(request)
          return failure("invalid_request", 400) unless data

          dispatch(action, request, data)
        rescue Error => e
          delay = e.retry_after_ms
          failure(e.code, e.status, delay)
        rescue StandardError => e
          HttpBoundary.failure(OAuth2::Error.new(code: "server_error", cause: e))
        end

        # Return a Rack 3 application with a fixed trusted origin and bounded input reads.
        # @example
        #   service = Udibo::OAuth2::Identity::MailService.new(users: Object.new, delivery: ->(_) {})
        #   Udibo::OAuth2::Identity::Routes.new(service).rack(origin: "https://app.example")
        def rack(origin:)
          base = self.origin(origin)
          lambda do |env|
            Rack.response(call(Rack.request(env, origin: base, max_bytes: @limit)))
          rescue BodyTooLarge
            Rack.response(failure("invalid_request", 413))
          rescue ArgumentError, KeyError
            Rack.response(failure("invalid_request", 400))
          end
        end

        private

        def origin(value)
          uri = URI.parse(value)
          unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && !uri.query && !uri.fragment && uri.path.to_s.empty?
            raise ArgumentError, "expected an origin"
          end

          value.dup.freeze
        end

        def trusted?(request, uri)
          return false if request.values("origin").size > 1 || request.values("sec-fetch-site").size > 1

          supplied = request.header("origin")
          site = request.header("sec-fetch-site")
          return true if supplied && @origins.include?(supplied)
          return %w[same-origin none].include?(site) if site
          return true unless supplied

          other = URI.parse(origin(supplied))
          return false unless other.host == uri.host
          return other.port == uri.port if other.scheme == uri.scheme

          other.scheme == "https" && uri.scheme == "http" && other.port == 443 && uri.port == 80
        rescue ArgumentError, URI::InvalidURIError
          false
        end

        def parse(request)
          return unless request.values("content-type").size == 1

          type = request.header("content-type").to_s.partition(";").first.strip.downcase
          data = type == "application/json" ? UniqueMembers.object(request.body) : HttpBoundary.form(request, @limit)
          %w[identifier password email token].each do |key|
            next unless data.key?(key)

            value = data.fetch(key)
            return nil unless value.is_a?(String) && !Secret.placeholder?(value)
          end
          data
        rescue OAuth2::Error, JSON::ParserError, ArgumentError
          nil
        end

        def dispatch(action, request, data)
          password = Secret.new(data.fetch("password", ""))
          token = Secret.new(data.fetch("token", ""))
          case action
          when :request_password_reset
            @service.request_password_reset(data.fetch("email", ""))
          when :reset_password
            return failure("invalid_token", 400) unless @service.reset_password(token: token, password: password)
          when :verify_email
            session = @session || raise(ArgumentError)
            return verification(@service.verify_email(token, session_user_id: session.call(request)))
          else
            handler = @authenticated || raise(ArgumentError)
            if action == :sign_up
              return failure("invalid_request", 400) if password.expose.empty?

              user = @service.sign_up(profile: data.except("password"), password: password)
            else
              user = @service.sign_in(identifier: data.fetch("identifier", ""), password: password)
              return failure("invalid_credentials", 401) unless user
            end
            return handler.call(request, user, action)
          end
          HttpBoundary.json({ "ok" => true })
        end

        def verification(result)
          case result.fetch(:status)
          when "success" then HttpBoundary.json({ "ok" => true, "userId" => result.fetch(:user_id) })
          when "sign-in-required" then failure("sign_in_required", 401)
          when "wrong-account" then failure("wrong_account", 403)
          when "expired" then failure("token_expired", 400)
          else failure("token_invalid", 400)
          end
        end

        def failure(code, status, delay = nil)
          # @type var headers: Udibo::OAuth2::headers
          headers = []
          headers << ["retry-after", delay.fdiv(1000).ceil.to_s] if delay
          HttpBoundary.json({ "error" => code }, status: status, headers: headers)
        end
      end
    end
  end
end
