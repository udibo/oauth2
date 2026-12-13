# frozen_string_literal: true

require "stringio"

module Udibo
  module OAuth2
    # Rack 3 resource protection without a runtime Rack dependency.
    module Rack
      # Verify a request before passing it to a downstream Rack app.
      class Protection
        # Environment key set only after authentication and authorization succeed.
        TOKEN = "udibo.oauth2.token"

        # Declare a scope and optional requirements from trusted application claims.
        # @example
        #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
        #   app = ->(_env) { [204, {}, []] }
        #   Udibo::OAuth2::Rack::Protection.new(app, server: server, origin: "https://api.example", scope: "read")
        def initialize(app, server:, origin:, scope: nil, roles: [], org_roles: [], permissions: [],
                       organization: nil, claims: nil, max_bytes: DEFAULTS.fetch("max_request_body_bytes"))
          uri = URI.parse(origin)
          unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && !uri.query && !uri.fragment &&
                 uri.path.to_s.empty?
            raise ArgumentError, "expected an origin"
          end
          raise ArgumentError, "invalid request limit" unless max_bytes.is_a?(Integer) && max_bytes.positive?

          raise ArgumentError, "expected a scope or string" unless scope.nil? || scope.is_a?(String) || scope.is_a?(Scope)

          required = scope && Scope.parse(scope.to_s)
          # @type var rules: Hash[Symbol, untyped]
          rules = { roles: roles, org_roles: org_roles, permissions: permissions }.transform_values do |values|
            unless values.is_a?(Array) && values.all? { |v| v.is_a?(String) && !v.empty? }
              raise ArgumentError, "invalid claim requirements"
            end

            values.map { |v| v.dup.freeze }.freeze
          end
          rules.reject! { |_, values| values.empty? }
          unless organization.nil?
            if organization == :any
              rules[:organization] = :any
            elsif organization.is_a?(Hash) && [%i[id], %i[slug]].include?(organization.keys) &&
                  organization.values.first.is_a?(String)
              rules[:organization] = organization.transform_values { |v| v.dup.freeze }.freeze
            else
              raise ArgumentError, "expected :any, {id: ...} or {slug: ...}"
            end
          end
          raise ArgumentError, "supply a claims resolver" unless claims || rules.empty?

          @server = server
          @claims = claims
          @scope = required
          @rules = rules.freeze
          @app = app
          @origin = origin.dup.freeze
          @limit = max_bytes
        rescue URI::InvalidURIError
          raise ArgumentError, "invalid origin", cause: nil
        end

        # Expose the verified token in env and replay the bounded request body.
        # Successful downstream responses, including streaming bodies, pass through.
        # @example
        #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
        #   app = ->(_env) { [204, {}, []] }
        #   guard = Udibo::OAuth2::Rack::Protection.new(app, server: server, origin: "https://api.example")
        #   guard.call("REQUEST_METHOD" => "GET", "PATH_INFO" => "/")
        def call(env)
          env.delete(TOKEN)
          begin
            input = env["rack.input"]
            input.rewind if input.respond_to?(:rewind)
            request = Rack.request(env, origin: @origin, max_bytes: @limit)
            env["rack.input"] = StringIO.new(request.body) if input
          rescue BodyTooLarge
            return Udibo::HttpError.new(status: 413).to_rack
          rescue ArgumentError, KeyError
            return Udibo::HttpError.new(status: 400).to_rack
          end
          result = @server.protect(request, required_scope: @scope) do |token|
            unless @rules.empty?
              authorization = Authorization.from_claims(@claims.call(token), scope: token.scope)
              authorization.require!(**@rules)
            end
            env[TOKEN] = token
            Response.new(status: 204)
          end
          return Rack.response(result) unless env.key?(TOKEN)

          @app.call(env)
        end
      end
    end
  end
end
