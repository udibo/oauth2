# frozen_string_literal: true

require "udibo/oauth2"

module Udibo
  # OAuth 2.0 and OpenID Connect for Ruby.
  module OAuth2
    # Mount OAuth endpoints and protect Action Controller actions.
    module Rails
      def self.load_framework
        yield "rails"
        yield "action_controller/railtie"
      rescue LoadError => e
        raise unless %w[rails action_controller/railtie].include?(e.path)

        raise LoadError, "Install railties and actionpack in the host application to use udibo-oauth2-rails"
      end
      private_class_method :load_framework
      load_framework { |path| require path }
      require "udibo/http_error/action_controller"

      FILTERS = %i[password secret token authorization cookie assertion code state verifier challenge
                   credential otp recovery passkey].freeze
      private_constant :FILTERS

      # Configure log filtering and install the Rails router extension.
      # @example
      #   app = Struct.new(:config).new(Struct.new(:filter_parameters).new([]))
      #   Udibo::OAuth2::Rails.install(app)
      def self.install(app)
        app.config.filter_parameters |= FILTERS
        ::ActionDispatch::Routing::Mapper.include(Routes)
      end

      # Install the integration before request parameter filters are compiled.
      class Railtie < ::Rails::Railtie
        initializer "udibo.oauth2", before: :load_config_initializers do |app|
          Udibo::OAuth2::Rails.install(app)
        end
      end

      # Convert a core handler to a Rails mount with a fixed public origin.
      class Endpoint
        # Supply an authorization server, identity handler or BFF.
        # @example
        #   Udibo::OAuth2::Rails::Endpoint.new(->(_) { Udibo::OAuth2::Response.new(status: 204) },
        #                                    origin: "https://app.example")
        def initialize(handler, origin:, logger: ::Rails.logger)
          uri = URI.parse(origin)
          unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo && !uri.query && !uri.fragment &&
                 uri.path.to_s.empty?
            raise ArgumentError, "expected an origin"
          end

          @handler = handler
          @origin = origin.dup.freeze
          @logger = logger
        end

        # Handle a Rack request without parsing Rails parameters or folding cookies.
        # @example
        #   endpoint = Udibo::OAuth2::Rails::Endpoint.new(->(_) { Udibo::OAuth2::Response.new(status: 204) },
        #                                                origin: "https://app.example")
        #   endpoint.call(::Rack::MockRequest.env_for("/"))
        def call(env)
          begin
            request = OAuth2::Rack.request(env, origin: @origin)
          rescue BodyTooLarge
            return Udibo::HttpError.new(status: 413).to_rack
          rescue ArgumentError, KeyError
            return Udibo::HttpError.new(status: 400).to_rack
          end
          OAuth2::Rack.response(@handler.call(request))
        rescue Udibo::HttpError => e
          e.to_rack
        rescue StandardError
          @logger&.error("OAuth endpoint failed")
          Udibo::HttpError.new(status: 500).to_rack
        end
      end

      # Rails routes DSL. The configured public URLs include the mount prefix.
      module Routes
        # Mount an OAuth handler with a unique route name.
        # @example
        #   router = ActionDispatch::Routing::RouteSet.new
        #   router.draw do
        #     extend Udibo::OAuth2::Rails::Routes
        #     mount_oauth2(->(_) { Udibo::OAuth2::Response.new(status: 204) }, at: "/",
        #                  as: :identity, origin: "https://app.example")
        #   end
        def mount_oauth2(handler, at:, as:, origin:)
          endpoint = Endpoint.new(handler, origin: origin)
          mount(endpoint, at: at, as: as, format: false)
        end
      end

      # Protect Rails actions and render raised HTTP errors as Problem Details.
      module Controller
        # Register the error renderer and class-level action filter.
        # @example
        #   Class.new(ActionController::API) { include Udibo::OAuth2::Rails::Controller }
        def self.included(controller)
          controller.include(Udibo::HttpError::ActionController)
          controller.extend(ClassMethods)
        end

        # The authenticated token for this action, available after the filter.
        # @example
        #   Class.new(ActionController::API) { include Udibo::OAuth2::Rails::Controller }.new.oauth_token
        attr_reader :oauth_token

        # Action filter declarations.
        module ClassMethods
          # Require every named role and permission from trusted application claims.
          # Pass Rails action selection keywords such as only: or except:.
          # @example
          #   reader = Object.new
          #   def reader.get_token(_) = nil
          #   api = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
          #   Class.new(ActionController::API) do
          #     include Udibo::OAuth2::Rails::Controller
          #     require_oauth2 api, origin: "https://api.example", scope: "read", only: :show
          #   end
          def require_oauth2(server, origin:, scope: nil, roles: [], org_roles: [], permissions: [],
                             organization: nil, claims: nil, **filters)
            unless (filters.keys - %i[only except if unless prepend]).empty?
              raise ArgumentError, "unknown authorization option"
            end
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

            public_origin = origin.dup.freeze
            before_action(**filters) do
              # @type self: Udibo::OAuth2::Rails::Controller
              check_oauth2(server, public_origin, required, rules, claims)
            end
          end
        end

        private

        def check_oauth2(server, origin, scope, rules, claims)
          env = request.env
          input = env["rack.input"]
          begin
            input&.rewind
            message = OAuth2::Rack.request(env, origin: origin)
          rescue BodyTooLarge
            raise Udibo::HttpError.new(status: 413)
          rescue ArgumentError, KeyError
            raise Udibo::HttpError.new(status: 400)
          ensure
            input&.rewind
          end
          result = server.protect(message, required_scope: scope) do |token|
            unless rules.empty?
              authorization = Authorization.from_claims(claims.call(token), scope: token.scope)
              authorization.require!(**rules)
            end
            @oauth_token = token
            Response.new(status: 204)
          end
          return if result.status == 204

          status, fields, body = OAuth2::Rack.response(result)
          self.status = status
          fields.each { |name, value| response.set_header(name, value) }
          self.response_body = body
        end
      end
    end
  end
end
