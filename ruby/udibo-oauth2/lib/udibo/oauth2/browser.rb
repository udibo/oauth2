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

    # A cookie cannot fit even after dropping optional data.
    class SessionCookieTooLargeError < StandardError; end

    # Encrypted browser storage. Keep the newest key first during rotation.
    # A session cookie cannot be revoked remotely. Use server storage for back-channel logout.
    class BrowserCookies
      # Lifetime in seconds from sealing to expiry.
      # @example
      #   Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token).max_age
      attr_reader :max_age

      # Bind independent pending and session keys to a deployment. Supply at least 32 random bytes per key.
      # @example
      #   Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token, context: "https://app.example")
      def initialize(secret:, context: nil, clock: Clock.new, max_age: DEFAULT_SESSION_MAX_AGE_MS / 1000, max_pending: 3)
        keys = secret.is_a?(Array) ? secret.dup : [secret]
        unless !keys.empty? && keys.all? { |key| key.is_a?(Secret) && key.expose.bytesize >= 32 }
          raise ArgumentError, "cookie keys need 32 bytes"
        end
        raise ArgumentError, "invalid bounds" unless [max_age, max_pending].all? { |n| n.is_a?(Integer) && n.positive? }
        if !context.nil? && (!context.is_a?(String) || context.empty? || !context.b.force_encoding("UTF-8").valid_encoding?)
          raise ArgumentError, "invalid cookie context"
        end

        @clock = clock
        @max_age = max_age
        @max_pending = max_pending
        @sessions = sealers(keys, "session", context)
        @pending = sealers(keys, "auth-request", context)
      end

      # Read live pending records. These are plaintext storage records with PKCE verifiers.
      # @example
      #   Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token).pending(nil)
      def pending(value)
        data = decode(@pending, value) || {}
        data.select do |_, record|
          record.is_a?(Hash) && current?(record["createdAt"], 600) && record["codeVerifier"].is_a?(String) &&
            !record["codeVerifier"].empty? && !Secret.placeholder?(record["codeVerifier"])
        end
      end

      # Encrypt pending storage records. Retain the new request first when enforcing browser limits.
      # @example
      #   Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token).seal_pending({})
      def seal_pending(records, keep: nil)
        entries = records.sort_by { |state, row| [state == keep ? 0 : 1, -row.fetch("createdAt")] }.take(@max_pending)
        loop do
          value = @pending.fetch(0).seal_json(entries.to_h)
          return value if value.expose.bytesize <= 3800
          raise SessionCookieTooLargeError if entries.size <= 1

          entries.pop
        end
      end

      # Seal a session row. Omit an oversized ID token without changing the caller's record.
      # @example
      #   tokens = { "access_token" => Udibo::OAuth2::Secret.new("example"), "token_type" => "Bearer" }
      #   cookies = Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token)
      #   cookies.create({tokens: tokens, created_at: Time.at(0)})
      def create(row)
        data = SessionRecord.stored(row)
        record = { "issuedAt" => milliseconds, "data" => data }
        value = @sessions.fetch(0).seal_json(record)
        if value.expose.bytesize > 3800 && data.fetch("tokens").key?("idToken")
          record["data"] = data.merge("tokens" => data.fetch("tokens").except("idToken"))
          value = @sessions.fetch(0).seal_json(record)
        end
        raise SessionCookieTooLargeError if value.expose.bytesize > 3800

        value
      end

      # Reseal a replacement under the current key. Prior cookies remain valid until expiry.
      # @example
      #   cookies = Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token)
      #   tokens = { "access_token" => Udibo::OAuth2::Secret.new("example"), "token_type" => "Bearer" }
      #   row = {tokens: tokens, created_at: Time.at(0)}
      #   cookies.update(cookies.create(row), row)
      def update(_id, row)
        create(row)
      end

      # Restore a live session with wrapped credentials or return nil. A session ends
      # max_age seconds after sign-in however often it is resealed. A sealed cookie
      # cannot be revoked before then; use a server-side store when sign-out must be final.
      # @example
      #   Udibo::OAuth2::BrowserCookies.new(secret: Udibo::OAuth2::Crypto.random_token).read(Udibo::OAuth2::Secret.new("bad"))
      def read(value)
        record = decode(@sessions, value)
        return unless record && current?(record["issuedAt"], @max_age)

        data = record["data"]
        return unless data.is_a?(Hash) && current?(data["createdAt"], @max_age)

        SessionRecord.restore(data)
      rescue ArgumentError
        nil
      end

      private

      def sealers(keys, kind, context)
        info = "udibo:oauth2:bff:#{kind}-cookie:v1"
        info += ":context:#{context}" if context
        raise ArgumentError, "cookie context too long" if info.bytesize > 1024

        keys.map { |key| Sealer.new(secret: key, info: info) }.freeze
      end

      def current?(issued, seconds)
        now = milliseconds
        issued.is_a?(Integer) && issued <= now && now < issued + (seconds * 1000)
      end

      def milliseconds
        (@clock.now.to_r * 1000).floor
      end

      def decode(keys, value)
        return unless value && value.expose.bytesize.between?(1, 4096)

        keys.each do |key|
          data = key.open_json(value)
          return data if data.is_a?(Hash)
        end
        nil
      end
    end
  end
end
