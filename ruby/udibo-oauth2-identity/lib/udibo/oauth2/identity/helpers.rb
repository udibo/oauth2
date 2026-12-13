# frozen_string_literal: true

module Udibo
  module OAuth2
    # Sign-in identifiers, session checks and private email links.
    module Identity
      # Query key for a sign-in link browser binding.
      SIGN_IN_LINK_BINDING_PARAM = "binding"
      # New password work factor.
      DEFAULT_PBKDF2_ITERATIONS = DEFAULTS.fetch("pbkdf2_iterations")
      # Work factor used before stored credentials recorded their iteration count.
      LEGACY_PBKDF2_ITERATIONS = DEFAULTS.fetch("pbkdf2_legacy_iterations")
      # Stored password hash format name.
      PBKDF2_SHA256 = "pbkdf2-sha256"
      # Number of characters in a normalized recovery code.
      RECOVERY_CODE_LENGTH = 16
      # Default registration algorithms in order of preference.
      DEFAULT_PASSKEY_ALGORITHMS = %w[EdDSA ES256 RS256].freeze
      # Authentication method reference for proof of possession.
      PASSKEY_AMR = "pop"

      # Generate a random hexadecimal salt for a new credential.
      # @example
      #   Udibo::OAuth2::Identity.generate_salt
      def self.generate_salt(bytes: 16)
        raise ArgumentError, "invalid salt length" unless bytes.is_a?(Integer) && bytes.positive?

        SecureRandom.hex(bytes)
      end

      # Route a trimmed identifier to a lookup. Password checking remains the service's responsibility.
      # @example
      #   lookup = Udibo::OAuth2::Identity.identifier_resolver(email: ->(email) { email })
      #   lookup.call(" person@example.org ")
      def self.identifier_resolver(email: nil, username: nil, phone: nil)
        lookups = { "email" => email, "username" => username, "phone" => phone }.freeze
        lambda do |input|
          value, kind = Text.identifier(input)
          lookups.fetch(kind)&.call(value)
        end
      end

      # Test session freshness using the application's clock and a window in seconds.
      # @example
      #   Udibo::OAuth2::Identity.recently_authenticated?(Time.at(50), max_age: 30, now: Time.at(70))
      def self.recently_authenticated?(authenticated_at, max_age:, now:)
        return false unless authenticated_at && authenticated_at > Time.at(0)

        (now - authenticated_at).abs <= max_age
      end

      # Check the optional session listing capability before displaying account sessions.
      # @example
      #   Udibo::OAuth2::Identity.supports_session_listing?(Object.new)
      def self.supports_session_listing?(service)
        service.respond_to?(:list_by_user)
      end

      # Keep the nonce in the initiating browser session. Send only the binding with the request.
      # @example
      #   Udibo::OAuth2::Identity.create_sign_in_link_binding.fetch(:binding).length
      def self.create_sign_in_link_binding(nonce: nil)
        kept = nonce && valid_nonce?(nonce) ? nonce : Crypto.random_token
        { nonce: kept, binding: Crypto.challenge(kept).freeze }.freeze
      end

      # Check the stored binding before redeeming a single-use sign-in link.
      # @example
      #   pair = Udibo::OAuth2::Identity.create_sign_in_link_binding
      #   Udibo::OAuth2::Identity.verify_sign_in_link_binding?(**pair)
      def self.verify_sign_in_link_binding?(nonce:, binding:)
        return false unless nonce

        valid_nonce?(nonce) && binding.is_a?(String) && Crypto.secure_equal?(Crypto.challenge(nonce), binding)
      end

      def self.valid_nonce?(value)
        value.is_a?(Secret) && /\A[A-Za-z0-9_-]{43}\z/.match?(value.expose)
      end
      private_class_method :valid_nonce?

      # Build a delivery URL from a trusted application origin and path. The entire URL is secret.
      # @example
      #   Udibo::OAuth2::Identity.token_url("https://app.example", Udibo::OAuth2::Secret.new("token"), path: "/verify")
      def self.token_url(base, token, path:, param: "token")
        origin = URI.parse(base)
        unless origin.is_a?(URI::HTTP) && origin.host && !origin.userinfo && !token.expose.empty? && !param.empty?
          raise ArgumentError, "invalid token URL configuration"
        end

        url = URI.join(base, path)
        unless url.is_a?(URI::HTTP) && [url.scheme, url.host, url.port] == [origin.scheme, origin.host, origin.port] &&
               !url.userinfo
          raise ArgumentError, "token URL must stay on the application origin"
        end

        query = URI.decode_www_form(url.query.to_s).reject { |key, _| key == param }
        url.query = URI.encode_www_form(query << [param, token.expose])
        Secret.new(url.to_s)
      end

      # Build an email verification link.
      # @example
      #   Udibo::OAuth2::Identity.verification_url("https://app.example", Udibo::OAuth2::Secret.new("token"))
      def self.verification_url(base, token, path: "/verify-email")
        token_url(base, token, path: path)
      end

      # Build a password reset link.
      # @example
      #   Udibo::OAuth2::Identity.reset_url("https://app.example", Udibo::OAuth2::Secret.new("token"))
      def self.reset_url(base, token, path: "/reset-password")
        token_url(base, token, path: path)
      end

      # Build a passwordless sign-in link.
      # @example
      #   Udibo::OAuth2::Identity.sign_in_url("https://app.example", Udibo::OAuth2::Secret.new("token"))
      def self.sign_in_url(base, token, path: "/signin-link")
        token_url(base, token, path: path)
      end

      # Build an account unlock link.
      # @example
      #   Udibo::OAuth2::Identity.unlock_url("https://app.example", Udibo::OAuth2::Secret.new("token"))
      def self.unlock_url(base, token, path: "/unlock-account")
        token_url(base, token, path: path)
      end
    end
  end
end
