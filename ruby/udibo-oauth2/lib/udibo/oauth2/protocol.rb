# frozen_string_literal: true

require "json"
module Udibo
  module OAuth2
    # Generated protocol tables. Update them from the shared specifications.
    PROTOCOL = JSON.parse(File.read(File.join(__dir__.to_s, "protocol.json")), freeze: true)
    private_constant :PROTOCOL

    # Default lifetimes, byte limits, cache controls and protection space.
    DEFAULTS = PROTOCOL.fetch("defaults")

    # Standard endpoint paths, HTTP methods and discovery field names.
    ENDPOINTS = PROTOCOL.fetch("endpoints")

    # Boundary helpers shared by resource and authorization handlers.
    module HttpBoundary
      module_function

      def json(data, status: 200, cache: "no-store", pragma: true, headers: [])
        # @type var fields: headers
        fields = [["content-type", "application/json;charset=UTF-8"], ["cache-control", cache]]
        fields << %w[pragma no-cache] if pragma && cache == "no-store"
        Response.new(status: status, headers: fields + headers, body: JSON.generate(data))
      end

      def failure(error, challenge: nil, format: :oauth2, cache: true, status_override: nil)
        status, fields, body = Error.at_boundary(error).to_rack(format: format)
        fields["cache-control"] = "no-store" if cache
        fields["pragma"] = "no-cache" if cache
        fields.delete("www-authenticate")
        fields["www-authenticate"] = challenge if challenge
        # @type var pairs: headers
        pairs = []
        fields.each do |key, value|
          if value.is_a?(Array)
            value.each { |item| pairs << [key, item] }
          else
            pairs << [key, value]
          end
        end
        Response.new(status: status_override || status, headers: pairs, body: body.join)
      end

      def form(request, limit, bind_code: false)
        type = request.header("content-type").to_s.partition(";").first.strip
        unless type.casecmp?("application/x-www-form-urlencoded") && request.body.bytesize <= limit
          raise Error.new(code: "invalid_request")
        end

        parameters(request.body, bind_code: bind_code)
      end

      def parameters(bytes, bind_code: false)
        text = bytes.dup.force_encoding("UTF-8")
        raise Error.new(code: "invalid_request") unless text.valid_encoding?

        # @type var values: parameters
        values = {}
        # URI requires an ASCII input even when the form contains valid UTF-8.
        # Escape only literal non-ASCII octets, keeping existing escapes and separators intact.
        wire = text.ascii_only? ? text : text.b.gsub(/[\x80-\xff]/n) { |byte| format("%%%02X", byte.ord) }
        URI.decode_www_form(wire).each_with_object(values) do |(key, value), result|
          # Delay a duplicate thumbprint error until we have validated the redirect URI.
          if bind_code && key == "dpop_jkt" && result.key?(key)
            result[key] = nil
            next
          end
          raise Error.new(code: "invalid_request") if result.key?(key) && key != "resource"

          if key == "resource"
            (result[key] ||= []) << value
          else
            result[key] = value
          end
        end
      end

      def realm(value)
        raise ArgumentError, "invalid realm" unless /\A[ -~]+\z/.match?(value)

        value.gsub(/["\\]/) { |char| "\\#{char}" }
      end
    end
    private_constant :HttpBoundary
  end
end
