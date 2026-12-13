# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Expected refusal by an identity service. Inspect only the outermost exception.
      class Error < StandardError
        # Public refusal codes and the HTTP status for each.
        STATUS = {
          "invalid_credentials" => 401, "invalid_token" => 400, "rate_limited" => 429,
          "weak_password" => 422, "identifier_taken" => 409, "email_not_verified" => 403,
          "mfa_not_enrolled" => 409, "mfa_already_enrolled" => 409, "passkey_limit_reached" => 409,
          "passkey_not_registered" => 409, "captcha_failed" => 403, "forbidden_origin" => 403
        }.freeze

        # Stable refusal code.
        # @example
        #   Udibo::OAuth2::Identity::Error.new("invalid_token").code
        attr_reader :code
        # HTTP status for the refusal.
        # @example
        #   Udibo::OAuth2::Identity::Error.new("invalid_token").status
        attr_reader :status
        # Positive delay for throttled requests.
        # @example
        #   Udibo::OAuth2::Identity::Error.new("rate_limited", retry_after_ms: 100).retry_after_ms
        attr_reader :retry_after_ms

        # Build a refusal without including any application data.
        # @example
        #   Udibo::OAuth2::Identity::Error.new("invalid_credentials")
        def initialize(code, retry_after_ms: nil)
          @status = STATUS.fetch(code)
          if code == "rate_limited"
            raise ArgumentError unless retry_after_ms.is_a?(Integer) && retry_after_ms.positive?
          elsif !retry_after_ms.nil?
            raise ArgumentError
          end
          @retry_after_ms = retry_after_ms
          @code = code.dup.freeze
          super(@code)
        end
      end
    end
  end
end
