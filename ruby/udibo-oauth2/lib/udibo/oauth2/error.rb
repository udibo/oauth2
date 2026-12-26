# frozen_string_literal: true

module Udibo
  module OAuth2
    # An OAuth error with a local or upstream origin and a private cause.
    class Error < StandardError
      CATALOG = JSON.parse(File.read(File.join(__dir__.to_s, "errors.json")), freeze: true)
      private_constant :CATALOG

      # OAuth wire code.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope").code
      attr_reader :code

      # HTTP status from the shared error catalog.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope").status
      attr_reader :status

      # Description safe to render at the boundary.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope").description
      attr_reader :description

      # Optional public error documentation URI.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope").uri
      attr_reader :uri

      # Headers remaining after the shared response allowlist.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope").headers
      attr_reader :headers

      # Status, error identifier and numeric delay of a refused permission check.
      # @example
      #   Udibo::OAuth2::Error.new(code: "server_error").upstream_status
      attr_reader :upstream_status, :upstream_code, :retry_after_seconds

      # Construct a local error using a recognized code.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope", message: "Unknown scope")
      def initialize(code:, message: nil, uri: nil, headers: {}, extensions: {}, cause: nil)
        rule = CATALOG.fetch(code) { raise ArgumentError, "unknown OAuth error code" }
        @code = code.dup.freeze
        @status = rule.fetch("status")
        @original = cause
        @upstream = false
        @uri = uri&.dup&.freeze
        @description = exposed? && message && !message.empty? ? message.dup.freeze : rule.fetch("default_description")
        allowed = rule.fetch("headers")
        fields = headers.select { |key, _| key.ascii_only? && allowed.include?(key.downcase) }
        members = extensions.except("error", "error_uri", "error_description").merge("error" => @code)
        members["error_uri"] = @uri if @uri
        @problem = HttpError.new(status: @status, title: rule.fetch("title"), detail: @description,
                                 type: @uri, extensions: members, headers: fields)
        @headers = @problem.headers.reject { |pair| pair.first == "content-type" }.freeze
        super(message || @description)
      end

      # Wrap a failed exchange with another server. The result is never relayed.
      # @example
      #   Udibo::OAuth2::Error.upstream(code: "invalid_client")
      def self.upstream(code:, message: nil, cause: nil, refusal: nil)
        error = Error.new(code: CATALOG.key?(code) ? code : "server_error", message: message, cause: cause)
        error.instance_variable_set(:@upstream, true)
        error.send(:record_refusal, refusal) if refusal
        error
      end

      def record_refusal(response)
        @upstream_status = response.status
        delays = response.values("retry-after")
        @retry_after_seconds = delays.fetch(0).to_i if delays.one? && /\A[0-9]{1,9}\z/.match?(delays.fetch(0))
        return if response.body.bytesize > 65_536

        code = UniqueMembers.object(response.body)["error"]
        @upstream_code = code if code.is_a?(String) && /\A[A-Za-z0-9_.-]{1,128}\z/.match?(code)
      rescue JSON::ParserError, ArgumentError
        nil
      end
      private :record_refusal

      # Preserve only the outermost local OAuth error.
      # @example
      #   Udibo::OAuth2::Error.at_boundary(IOError.new)
      def self.at_boundary(error)
        return error if error.is_a?(Error) && !error.upstream?

        Error.new(code: "server_error", cause: error)
      end

      # The original exception for private diagnostics.
      # @example
      #   Udibo::OAuth2::Error.at_boundary(IOError.new).cause
      def cause
        @original || super
      end

      # Whether the error came from a library client.
      # @example
      #   Udibo::OAuth2::Error.upstream(code: "invalid_client").upstream?
      def upstream?
        @upstream
      end

      # Whether the local message can be rendered.
      # @example
      #   Udibo::OAuth2::Error.new(code: "server_error").exposed?
      def exposed?
        !upstream? && status < 500
      end

      # Return status, headers and body using RFC 6749 or RFC 9457.
      # @example
      #   Udibo::OAuth2::Error.new(code: "invalid_scope").to_rack(format: :problem_details)
      def to_rack(format: :oauth2)
        return Error.at_boundary(self).to_rack(format: format) if upstream?

        status_code, fields, body = @problem.to_rack
        return [status_code, fields, body] if format == :problem_details

        raise ArgumentError, "unknown error format" unless format == :oauth2

        fields["content-type"] = "application/json;charset=UTF-8"
        payload = { "error" => code, "error_description" => description, "error_uri" => uri }.compact
        [status_code, fields, [JSON.generate(payload)]]
      end
    end
  end
end
