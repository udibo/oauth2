# frozen_string_literal: true

module Udibo
  # Browser navigation helpers for applications and the BFF.
  module OAuth2
    # Default limit for a stored browser destination, in UTF-16 code units.
    DEFAULT_MAX_RETURN_TO_LENGTH = 2048

    # Return an application-local destination or the trusted fallback.
    # @example
    #   Udibo::OAuth2.safe_return_to("/reports?year=2026", "/home")
    def self.safe_return_to(value, fallback = "/", max_length: DEFAULT_MAX_RETURN_TO_LENGTH)
      unless (max_length.is_a?(Integer) && max_length >= 0) || max_length == Float::INFINITY
        raise ArgumentError, "invalid return path limit"
      end
      return fallback unless value.is_a?(String) && value.bytesize <= max_length * 3

      text = value.b.force_encoding("UTF-8")
      return fallback unless text.valid_encoding? && text.encode("UTF-16LE").bytesize <= max_length * 2

      Browser.local_path?(text) ? text : fallback
    end

    # Resume an in-flight authorization request or start sign-in for a local destination.
    # The configured login path and fallback must be trusted.
    # @example
    #   Udibo::OAuth2.login_continuation("/notes", authorize_endpoint: "https://issuer.example/authorize")
    def self.login_continuation(return_to, authorize_endpoint: nil, login_path: "/auth/login", default_return_to: "/",
                                max_return_to_length: DEFAULT_MAX_RETURN_TO_LENGTH)
      target = safe_return_to(return_to, default_return_to, max_length: max_return_to_length)
      if authorize_endpoint && !authorize_endpoint.empty?
        endpoint = URI.parse(authorize_endpoint)
        path = endpoint.path || raise(ArgumentError, "invalid authorization endpoint")
        path = "/#{path}" unless path.start_with?("/")
        return target if Browser.normalized_path(target) == Browser.normalized_path(path)
      end
      encoded = target.b.gsub(/[^A-Za-z0-9!~*'()._-]/) { |byte| format("%%%02X", byte.ord) }
      "#{login_path}?return_to=#{encoded}"
    rescue URI::InvalidURIError
      raise ArgumentError, "invalid authorization endpoint", cause: nil
    end

    # Browser-facing URL and cookie parsing shared by the proxy and callback.
    module Browser
      module_function

      def cookie(header, name)
        header.to_s.split(";").each do |pair|
          key, separator, value = pair.partition("=")
          next if separator.empty? || key.strip != name

          value = value.strip
          value = value[1...-1].to_s if value.size >= 2 && value.start_with?('"') && value.end_with?('"')
          next unless /\A[!#-+\--:\x3c-\x5b\x5d-~]*\z/.match?(value)

          return value.gsub(/(?:%[a-f0-9]{2})+/i) do |part|
            decoded = URI.decode_uri_component(part)
            decoded.valid_encoding? ? decoded : part
          end
        end
        nil
      end

      # Browser URL parsing handles backslashes as separators and percent-encoded
      # dots as dot segments before exposing the pathname. Preserve empty segments.
      def normalized_path(value)
        path = value.partition("?").first.partition("#").first.tr("\\", "/")
        segments = path.delete_prefix("/").split("/", -1)
        # @type var result: Array[String]
        result = []
        segments.each_with_index do |part, index|
          decoded = part.gsub(/%2e/i, ".")
          if [".", ".."].include?(decoded)
            result.pop if decoded == ".."
            result << "" if index == segments.size - 1
          else
            result << part
          end
        end
        "/#{result.join('/')}"
      end

      def local_path?(value)
        value.is_a?(String) && value.start_with?("/") && !value.start_with?("//", "/\\") &&
          value.valid_encoding? && !/[\x00-\x1f\x7f]/.match?(value) && !normalized_path(value).start_with?("//")
      end

      def proxy_url(base, request_url, strip_prefix: "")
        match = %r{\Ahttps?://[^/?#]+([^?#]*)(?:\?([^#]*))?}i.match(request_url)
        raise ArgumentError, "invalid inbound URL" unless match

        path = match[1].to_s.tr("\\", "/")
        check_path(path)
        prefix = strip_prefix.delete_suffix("/")
        path = path.delete_prefix(prefix) if path == prefix || path.start_with?("#{prefix}/")
        path = "/" if path.empty?
        uri = URI.parse(base)
        raise ArgumentError, "invalid upstream" unless uri.is_a?(URI::HTTP) && uri.hostname && !uri.userinfo

        uri.fragment = nil
        uri.path = uri.path.to_s.delete_suffix("/") + path.b.gsub(/[^\x21-\x7e]/) { |byte| format("%%%02X", byte.ord) }
        query = match[2].to_s
        if uri.query
          pinned = URI.decode_www_form(uri.query)
          incoming = URI.decode_www_form(query).reject { |name, _| pinned.assoc(name) }
          query = URI.encode_www_form(incoming + pinned)
        end
        uri.query = query.empty? ? nil : query
        uri.to_s
      end

      def check_path(path)
        raise ArgumentError, "proxy path has a control character" if /[\x00-\x1f\x7f]/.match?(path)
        raise ArgumentError, "proxy path has a dot segment" if path.gsub(/%2e/i, ".").split("/").intersect?([".", ".."])

        decoded = begin
          URI.decode_uri_component(path)
        rescue ArgumentError
          nil
        end
        raise ArgumentError, "proxy path segment has a malformed escape sequence" unless decoded&.valid_encoding?

        8.times do
          raise ArgumentError, "proxy path has a control character" if /[\x00-\x1f\x7f]/.match?(decoded)
          if decoded.tr("\\", "/").split("/").any? { |part| /\A\.{1,2}(?:;|\z)/.match?(part) }
            raise ArgumentError, "proxy path segment hides a dot segment"
          end
          return unless /%[0-9a-f]{2}/i.match?(decoded)

          decoded = URI::DEFAULT_PARSER.unescape(decoded)
          raise ArgumentError, "invalid decoded path" unless decoded.valid_encoding?
        end
        raise ArgumentError, "excessive URL encoding"
      end
    end
    private_constant :Browser

    # Authenticated cookie formats shared with the other language ports.
    class BrowserCookies
      def initialize(secret, context, clock)
        @clock = clock
        @sessions = Sealer.new(secret: secret, info: "udibo:oauth2:bff:session-cookie:v1:context:#{context}")
        @pending = Sealer.new(secret: secret, info: "udibo:oauth2:bff:auth-request-cookie:v1:context:#{context}")
      end

      def pending(value)
        data = decode(@pending, value) || {}
        data.select { |_, record| current?(record["createdAt"], 600) }
      end

      def seal_pending(records)
        records.shift while records.length > 3
        @pending.seal(JSON.generate(records)).expose
      end

      def seal_session(data)
        record = { "issuedAt" => milliseconds, "data" => data }
        value = @sessions.seal(JSON.generate(record)).expose
        if value.length > 3800
          data.fetch("tokens").delete("idToken")
          value = @sessions.seal(JSON.generate(record)).expose
        end
        raise ArgumentError, "cookie too large" if value.length > 3800

        value
      end

      def session(value)
        record = decode(@sessions, value)
        return unless record && current?(record["issuedAt"], 1_209_600)

        data = record.fetch("data").slice("tokens", "refreshToken", "user", "sid", "createdAt", "updatedAt", "sub").compact
        data["tokens"] =
          data.fetch("tokens").slice("accessToken", "tokenType", "accessTokenExpiresAt", "scope", "idToken").compact
        data
      end

      private

      def current?(issued, seconds)
        issued.is_a?(Integer) && issued <= milliseconds && milliseconds < issued + (seconds * 1000)
      end

      def milliseconds
        (@clock.now.to_r * 1000).floor
      end

      def decode(sealer, value)
        return unless value && !value.empty?

        plain = sealer.open(Secret.new(value))
        return unless plain

        JSON.parse(plain.force_encoding("UTF-8"), object_class: UniqueMembers, allow_duplicate_key: false)
      rescue JSON::ParserError, ArgumentError
        nil
      end
    end
    private_constant :BrowserCookies
  end
end
