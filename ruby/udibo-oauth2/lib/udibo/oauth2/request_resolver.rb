# frozen_string_literal: true

module Udibo
  module OAuth2
    # Select a fully configured server once for each incoming request.
    class AuthorizationServer
      # Use a resolver instead of passing static services. The block must
      # return an already validated AuthorizationServer. Failures never select
      # a fallback. Keep service stores and limiters alive across requests.
      # @example
      #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
      #   Udibo::OAuth2::AuthorizationServer.resolve { |_request| server }
      def self.resolve(&resolver)
        raise ArgumentError, "expected a request resolver" unless resolver

        RequestResolver.new(&resolver)
      end

      # A core request handler without a static issuer or endpoint list.
      class RequestResolver
        # Bind a resolver to the handler.
        # @example
        #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
        #   Udibo::OAuth2::AuthorizationServer::RequestResolver.new { |_request| server }
        def initialize(&resolver)
          @resolver = resolver || raise(ArgumentError, "expected a request resolver")
        end

        # Resolve once and dispatch the endpoint. Reject oversized form requests
        # before invoking application code.
        # @example
        #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
        #   handler = Udibo::OAuth2::AuthorizationServer.resolve { |_request| server }
        #   handler.call(Udibo::OAuth2::Request.new(method: "GET", url: server.endpoints.fetch("metadata")))
        def call(request)
          if request.method == "POST" && request.body.bytesize > DEFAULTS.fetch("max_request_body_bytes")
            return HttpBoundary.failure(Error.new(code: "invalid_request"), status_override: 413)
          end

          select_server(request).call(request)
        rescue StandardError => e
          HttpBoundary.failure(e)
        end

        # Authenticate against the resolved server's service set.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   client = Data.define(:id, :token_endpoint_auth_method).new("app", "none")
        #   server = kit::MemoryAuthorizationServer.new(clients: [{client: client}]).server
        #   handler = Udibo::OAuth2::AuthorizationServer.resolve { |_request| server }
        #   request = Udibo::OAuth2::Request.new(method: "POST", url: server.endpoints.fetch("token"),
        #     headers: [["content-type", "application/x-www-form-urlencoded"]], body: "client_id=app")
        #   handler.authenticate_client(request)
        def authenticate_client(request)
          raise Error.new(code: "invalid_request") if request.body.bytesize > DEFAULTS.fetch("max_request_body_bytes")

          select_server(request).authenticate_client(request)
        rescue StandardError => e
          raise Error.at_boundary(e)
        end

        # Verify the request through the selected server's resource policy.
        # @example
        #   server = Udibo::OAuth2::Testing::MemoryAuthorizationServer.new.server
        #   handler = Udibo::OAuth2::AuthorizationServer.resolve { |_request| server }
        #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://issuer.example/data")
        #   handler.protect(request) { |_token| Udibo::OAuth2::Response.new(status: 204) }
        def protect(request, required_scope: nil, &)
          select_server(request).protect(request, required_scope: required_scope, &)
        rescue StandardError => e
          HttpBoundary.failure(e)
        end

        private

        def select_server(request)
          server = @resolver.call(request)
          raise TypeError, "expected an AuthorizationServer" unless server.is_a?(AuthorizationServer)

          server
        end
      end
    end

    # Select a configured API once per request, without a fallback.
    class ResourceServer
      # Resolve the request before authenticating it.
      # @example
      #   reader = Object.new
      #   def reader.get_token(_value) = nil
      #   api = Udibo::OAuth2::ResourceServer.new(token_reader: reader)
      #   Udibo::OAuth2::ResourceServer.resolve { |_request| api }
      def self.resolve(&resolver)
        raise ArgumentError, "expected a request resolver" unless resolver

        RequestResolver.new(&resolver)
      end

      # Delegate resource checks to a single selected server.
      class RequestResolver
        # Retain the selection block across requests.
        # @example
        #   Udibo::OAuth2::ResourceServer::RequestResolver.new { |_request| raise "unknown tenant" }
        def initialize(&resolver)
          @resolver = resolver || raise(ArgumentError, "expected a request resolver")
        end

        # Verify the request with the selected API.
        # @example
        #   api = Udibo::OAuth2::ResourceServer.resolve { |_request| raise "unknown tenant" }
        #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://api.example/")
        #   begin
        #     api.authenticate(request)
        #   rescue Udibo::OAuth2::Error
        #     nil
        #   end
        def authenticate(request, required_scope: nil)
          select_server(request).authenticate(request, required_scope: required_scope)
        rescue StandardError => e
          raise Error.at_boundary(e)
        end

        # Run the application only on successful authentication.
        # @example
        #   api = Udibo::OAuth2::ResourceServer.resolve { |_request| raise "unknown tenant" }
        #   request = Udibo::OAuth2::Request.new(method: "GET", url: "https://api.example/")
        #   api.protect(request) { |_token| Udibo::OAuth2::Response.new(status: 204) }
        def protect(request, required_scope: nil, &)
          select_server(request).protect(request, required_scope: required_scope, &)
        rescue StandardError => e
          HttpBoundary.failure(e, cache: false)
        end

        private

        def select_server(request)
          server = @resolver.call(request)
          raise TypeError, "expected a ResourceServer" unless server.is_a?(ResourceServer)

          server
        end
      end
    end
  end
end
