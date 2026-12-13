# frozen_string_literal: true

module Udibo
  module OAuth2
    module Rack
      # Mount a core HTTP handler on Rack 3 with a fixed public authority.
      # Configure reverse proxies to preserve Host. Forwarded headers never
      # supply the scheme, hostname or port used to build the public URL.
      class Endpoint
        # The origin includes the public scheme and authority only.
        # @example
        #   handler = ->(_) { Udibo::OAuth2::Response.new(status: 204) }
        #   Udibo::OAuth2::Rack::Endpoint.new(handler, origin: "https://api.example")
        def initialize(handler, origin:, max_bytes: 65_536, logger: nil)
          uri = URI.parse(origin)
          host = uri.host
          port = uri.port
          unless uri.is_a?(URI::HTTP) && host && port && !uri.userinfo && !uri.query && !uri.fragment &&
                 uri.path.to_s.empty? && port.between?(1, 65_535)
            raise ArgumentError, "expected an origin"
          end
          raise ArgumentError, "invalid body limit" unless max_bytes.is_a?(Integer) && max_bytes.positive?

          @handler = handler
          @origin = origin.dup.freeze
          @authorities = ["#{uri.host}:#{uri.port}"]
          @authorities << host if uri.default_port == port
          @limit = max_bytes
          @logger = logger
        rescue URI::InvalidURIError
          raise ArgumentError, "expected an origin", cause: nil
        end

        # Check Host before reading the body. A mounted Bff uses its configured
        # origin even when Host differs, as required by the BFF origin contract.
        # @example
        #   handler = ->(_) { Udibo::OAuth2::Response.new(status: 204) }
        #   app = Udibo::OAuth2::Rack::Endpoint.new(handler, origin: "https://api.example")
        #   app.call("REQUEST_METHOD" => "GET", "HTTP_HOST" => "api.example", "PATH_INFO" => "/")
        def call(env)
          host = env["HTTP_HOST"]
          unless @handler.is_a?(Bff) || (host.is_a?(String) && host.ascii_only? &&
                                         @authorities.any? { |entry| entry.casecmp?(host) })
            return Udibo::HttpError.new(status: 400).to_rack
          end

          begin
            request = Rack.request(env, origin: @origin, max_bytes: @limit)
          rescue BodyTooLarge
            return Udibo::HttpError.new(status: 413).to_rack
          rescue ArgumentError, KeyError
            return Udibo::HttpError.new(status: 400).to_rack
          end
          Rack.response(@handler.call(request))
        rescue Udibo::HttpError => e
          e.to_rack
        rescue StandardError
          @logger&.error("OAuth endpoint failed")
          Udibo::HttpError.new(status: 500).to_rack
        end
      end
    end
  end
end
