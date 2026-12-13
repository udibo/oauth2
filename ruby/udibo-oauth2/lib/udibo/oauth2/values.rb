# frozen_string_literal: true

module Udibo
  module OAuth2
    # Distinct from a present JSON null, represented by nil.
    ABSENT = Object.new.freeze

    # An exact grant identifier. Known identifiers always return their named value.
    class GrantType
      # Check the syntax of a built-in or extension grant without constructing it.
      # @example
      #   Udibo::OAuth2::GrantType.valid?("client_credentials")
      def self.valid?(value)
        value.is_a?(String) && /\A[!-~]+\z/n.match?(value.b)
      end

      # Construct from visible ASCII, without trimming or case folding.
      # @example
      #   Udibo::OAuth2::GrantType.parse("client_credentials")
      def self.parse(value)
        raise ArgumentError, "invalid grant type" unless valid?(value)

        KNOWN.fetch(value) { new(value) }
      end

      private

      # Store the validated spelling.
      def initialize(value)
        @value = value.dup.freeze
        freeze
      end
      private_class_method :new

      public

      # Authorization code exchange.
      AUTHORIZATION_CODE = new("authorization_code")
      # Device authorization exchange.
      DEVICE_CODE = new("urn:ietf:params:oauth:grant-type:device_code")
      # Refresh an existing grant.
      REFRESH_TOKEN = new("refresh_token")
      # Authenticate the client itself.
      CLIENT_CREDENTIALS = new("client_credentials")
      # Resource owner credentials.
      PASSWORD = new("password")
      # RFC 8693 token exchange.
      TOKEN_EXCHANGE = new("urn:ietf:params:oauth:grant-type:token-exchange")

      # Return the exact wire spelling.
      # @example
      #   Udibo::OAuth2::GrantType::DEVICE_CODE.to_s
      def to_s
        @value
      end

      KNOWN = [AUTHORIZATION_CODE, DEVICE_CODE, REFRESH_TOKEN, CLIENT_CREDENTIALS, PASSWORD,
               TOKEN_EXCHANGE].to_h { |grant| [grant.to_s, grant] }.freeze
      private_constant :KNOWN

      # True for grants with a dedicated server slot.
      # @example
      #   Udibo::OAuth2::GrantType.parse("custom").known?
      def known?
        KNOWN.key?(@value)
      end

      # Compare known and extension names by exact spelling.
      # @example
      #   Udibo::OAuth2::GrantType.parse("password") == Udibo::OAuth2::GrantType::PASSWORD
      def ==(other)
        other.is_a?(GrantType) && other.to_s == @value
      end
      alias eql? ==

      # Hash by wire spelling.
      # @example
      #   Udibo::OAuth2::GrantType::PASSWORD.hash
      def hash
        @value.hash
      end
    end

    # Expiration checks use the caller's clock reading.
    module Expiry
      # Compare NumericDate against whole seconds. A malformed claim fails closed.
      # @example
      #   Udibo::OAuth2::Expiry.jwt?(now: Time.at(42), exp: 42)
      def self.jwt?(now:, exp: ABSENT, required: true, skew_seconds: 0)
        return required if exp.equal?(ABSENT)
        return true unless exp.is_a?(Integer) || exp.is_a?(Float)

        deadline = exp + skew_seconds
        !deadline.finite? || now.to_i >= deadline
      end

      # Compare stored timestamps in integer milliseconds.
      # @example
      #   Udibo::OAuth2::Expiry.stored?(now: Time.at(42), expires_at: Time.at(43))
      def self.stored?(now:, expires_at:, skew_seconds: 0)
        return false if expires_at.nil?
        return true unless expires_at.is_a?(Time)

        (now.to_r * 1000).floor >= (expires_at.to_r * 1000).floor + (skew_seconds * 1000)
      end
    end
  end
end
