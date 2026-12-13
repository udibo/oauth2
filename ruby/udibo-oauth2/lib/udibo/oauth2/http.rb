# frozen_string_literal: true

require "uri"

module Udibo
  module OAuth2
    # HTTP metadata shared by requests and responses.
    module Message
      # Ordered field pairs with lowercase names. Repeated fields stay separate.
      # @example
      #   Udibo::OAuth2::Response.new(status: 204).headers
      attr_reader :headers

      # Immutable body bytes.
      # @example
      #   Udibo::OAuth2::Response.new(status: 200, body: "hello").body
      attr_reader :body

      # Read all occurrences of a field without folding commas.
      # @example
      #   Udibo::OAuth2::Response.new(status: 200).values("set-cookie")
      def values(name)
        @headers.filter_map { |key, value| value if key.casecmp?(name) }
      end

      # Read the first occurrence, or nil when absent.
      # @example
      #   Udibo::OAuth2::Response.new(status: 200).header("content-type")
      def header(name)
        values(name).first
      end

      # Omit URLs, credentials, bodies and adapter state from ordinary inspection.
      # @example
      #   Udibo::OAuth2::Response.new(status: 200).inspect
      def inspect
        "#<#{self.class} [REDACTED]>"
      end
      alias to_s inspect

      private

      def initialize_message(headers, body)
        @headers = headers.map do |name, value|
          unless name.is_a?(String) && name.ascii_only? && /\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\z/.match?(name) &&
                 value.is_a?(String) && !/[\x00-\x08\x0a-\x1f\x7f]/n.match?(value.b)
            raise ArgumentError, "invalid HTTP header"
          end

          [name.downcase.freeze, value.dup.freeze].freeze
        end.freeze
        @body = body.b.freeze
        freeze
      end
    end

    # A complete HTTP request detached from the web framework.
    class Request
      include Message

      # Uppercase request method.
      # @example
      #   Udibo::OAuth2::Request.new(method: "GET", url: "https://example.org/").method
      attr_reader :method

      # Absolute target, including its original query.
      # @example
      #   Udibo::OAuth2::Request.new(method: "GET", url: "https://example.org/").url
      attr_reader :url

      # Application-owned adapter state, never forwarded by the HTTP transport.
      # @example
      #   Udibo::OAuth2::Request.new(method: "GET", url: "https://example.org/").extensions
      attr_reader :extensions

      # Capture a request independently of the caller's mutable buffers.
      # @example
      #   Udibo::OAuth2::Request.new(method: "POST", url: "https://example.org/token", body: "key=value")
      def initialize(method:, url:, headers: [], body: "", extensions: {})
        raise ArgumentError, "invalid HTTP method" unless /\A[A-Z][A-Z0-9_-]*\z/.match?(method)

        target = URI.parse(url)
        raise ArgumentError, "invalid HTTP target" unless target.is_a?(URI::HTTP) && target.hostname && !target.userinfo

        @method = method.dup.freeze
        @url = url.dup.freeze
        @extensions = extensions.dup.freeze
        initialize_message(headers, body)
      rescue URI::InvalidURIError
        raise ArgumentError, "invalid HTTP target", cause: nil
      end
    end

    # A status, ordered response fields and body bytes.
    class Response
      include Message

      # HTTP status code.
      # @example
      #   Udibo::OAuth2::Response.new(status: 204).status
      attr_reader :status

      # Capture an HTTP response.
      # @example
      #   Udibo::OAuth2::Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "ok")
      def initialize(status:, headers: [], body: "")
        raise ArgumentError, "invalid status" unless status.is_a?(Integer) && status.between?(100, 599)

        @status = status
        initialize_message(headers, body)
      end
    end

    # Rack 3 conversion without loading Rack.
    module Rack
      # Read at most one byte beyond the configured body limit. Supply a trusted origin behind a proxy.
      # @example
      #   env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/api" }
      #   Udibo::OAuth2::Rack.request(env, origin: "https://example.org")
      def self.request(env, origin:, max_bytes: 65_536)
        raise ArgumentError, "invalid body limit" unless max_bytes.is_a?(Integer) && max_bytes.positive?

        length = env.fetch("CONTENT_LENGTH", "").to_s
        raise ArgumentError, "invalid length" unless /\A[0-9]*\z/.match?(length)
        raise BodyTooLarge if length.to_i > max_bytes

        body = +"".b
        input = env["rack.input"]
        while input && (chunk = input.read(max_bytes + 1 - body.bytesize)) && !chunk.empty?
          body << chunk.b
          raise BodyTooLarge if body.bytesize > max_bytes
        end
        raise ArgumentError, "incomplete body" if !length.empty? && length.to_i != body.bytesize

        # @type var headers: headers
        headers = []
        env.each do |name, value|
          next unless name.start_with?("HTTP_") || %w[CONTENT_TYPE CONTENT_LENGTH].include?(name)

          headers << [name.delete_prefix("HTTP_").tr("_", "-"), value]
        end
        path = env["REQUEST_URI"] || "#{env['SCRIPT_NAME']}#{env['PATH_INFO']}"
        raise ArgumentError, "invalid request target" unless path.start_with?("/") && !path.include?("#")

        query = env["QUERY_STRING"].to_s
        path = "#{path}?#{query}" unless query.empty? || path.include?("?")
        Request.new(method: env.fetch("REQUEST_METHOD"), url: origin.delete_suffix("/") + path, headers: headers,
                    body: body, extensions: { "rack.env" => env })
      end

      # Convert to the Rack triplet. Repeated cookies remain separate even with Expires dates.
      # @example
      #   Udibo::OAuth2::Rack.response(Udibo::OAuth2::Response.new(status: 204))
      def self.response(message)
        fields = message.headers.group_by(&:first).transform_values do |pairs|
          values = pairs.map(&:last)
          values.size == 1 ? values.first : values
        end
        [message.status, fields, message.body.empty? ? [] : [message.body]]
      end
    end

    # A declared or streamed request exceeded its byte limit.
    class BodyTooLarge < StandardError
    end
  end
end
