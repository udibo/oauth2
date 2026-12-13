# frozen_string_literal: true

require "uri"

module Udibo
  module OAuth2
    # OAuth client credentials using the HTTP Basic scheme.
    module Basic
      # Return the client ID and wrapped password or nil. Authentication still
      # needs to verify a nonempty password against the registered secret.
      # @example
      #   Udibo::OAuth2::Basic.parse("Basic YTpi")
      def self.parse(header)
        match = %r{\A *basic +([A-Za-z0-9+/]+={0,2}) *\z}i.match(header)
        return unless match

        token = match[1].to_s
        return if token.size % 4 == 1 || (token.include?("=") && token.size % 4 != 0)

        decoded = token.unpack1("m").to_s.force_encoding("ISO-8859-1").encode("UTF-8")
        client, separator, password = decoded.partition(":")
        return if client.empty? || separator.empty? || /[\r\n]/.match?(password)

        secret = decode(password)
        return if /[\r\n]/.match?(secret)

        [decode(client), Secret.new(secret)]
      rescue ArgumentError
        nil
      end

      # Construct an Authorization header value. Treat the result as sensitive.
      # @example
      #   Udibo::OAuth2::Basic.encode("app", Udibo::OAuth2::Secret.new("example")).start_with?("Basic ")
      def self.encode(client_id, secret)
        parts = [client_id, secret.expose].map { |part| URI.encode_www_form_component(part) }
        "Basic #{[parts.join(':')].pack('m0')}"
      end

      def self.decode(value)
        decoded = URI.decode_www_form_component(value)
        decoded.valid_encoding? ? decoded : value
      rescue ArgumentError
        value
      end
      private_class_method :decode
    end
  end
end
