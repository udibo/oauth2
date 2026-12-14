# frozen_string_literal: true

require "time"

module Udibo
  module OAuth2
    # Immutable credentials for one client session. Keep refresh credentials in a separate store.
    class TokenBundle
      # Wrapped access credential.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example")).access_token
      attr_reader :access_token
      # Authorization scheme, Bearer or DPoP.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example")).token_type
      attr_reader :token_type
      # Absolute expiry, absent if the issuer did not specify a lifetime.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example")).expires_at
      attr_reader :expires_at
      # Granted scope as sent by the issuer.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example")).scope
      attr_reader :scope
      # Verified ID token when supplied.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example")).id_token
      attr_reader :id_token
      # Subject retained for checking refresh responses.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example")).subject
      attr_reader :subject

      # Snapshot a validated client response.
      # @example
      #   Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example"))
      def initialize(access_token:, token_type: "Bearer", expires_at: nil, scope: nil, id_token: nil, subject: nil)
        raise ArgumentError, "invalid access token" unless credential?(access_token)
        raise ArgumentError, "invalid ID token" unless id_token.nil? || credential?(id_token)
        raise ArgumentError, "invalid expiry" unless expires_at.nil? || expires_at.is_a?(Time)
        raise ArgumentError, "invalid scope" unless scope.nil? || scope.is_a?(String)
        raise ArgumentError, "invalid subject" unless subject.nil? || (subject.is_a?(String) && !subject.empty?)

        scheme = %w[Bearer DPoP].find { |s| token_type.is_a?(String) && s.casecmp?(token_type) }
        raise ArgumentError, "invalid scheme" unless scheme

        Scope.parse(scope) if scope && !scope.empty?
        @access_token = access_token
        @token_type = scheme
        @expires_at = expires_at&.getutc&.freeze
        @scope = scope&.dup&.freeze
        @id_token = id_token
        @subject = subject&.dup&.freeze
        freeze
      end

      # Expose credentials for an encrypted, access-controlled storage boundary only.
      # @example
      #   token = Udibo::OAuth2::Secret.new("example")
      #   Udibo::OAuth2::TokenBundle.new(access_token: token).stored.keys
      def stored
        { "access_token" => access_token.expose, "token_type" => token_type, "scope" => scope,
          "access_token_expires_at" => expires_at&.iso8601(9), "id_token" => id_token&.expose,
          "subject" => subject }.compact.freeze
      end

      # Restore trusted storage data. Require an explicit time zone and wrap credentials immediately.
      # @example
      #   Udibo::OAuth2::TokenBundle.restore({"access_token" => "example", "token_type" => "Bearer"})
      def self.restore(data)
        raise ArgumentError, "invalid stored token bundle" unless data.is_a?(Hash) && data.keys.all?(String)

        expiry = data["access_token_expires_at"]
        if data.key?("access_token_expires_at") && !(expiry.is_a?(String) && /(?:Z|[+-]\d\d:\d\d)\z/.match?(expiry))
          raise ArgumentError, "invalid stored expiry"
        end

        new(access_token: Secret.new(data.fetch("access_token")), token_type: data.fetch("token_type"),
            expires_at: expiry && Time.iso8601(expiry), scope: data["scope"], subject: data["subject"],
            id_token: data.key?("id_token") ? Secret.new(data.fetch("id_token")) : nil)
      rescue ArgumentError, KeyError, TypeError
        raise ArgumentError, "invalid stored token bundle", cause: nil
      end

      private

      def credential?(value)
        value.is_a?(Secret) && !value.expose.empty?
      end
    end

    # Single-session access token storage with immutable reads.
    class MemoryTokenStorage
      # Start with an empty slot.
      # @example
      #   Udibo::OAuth2::MemoryTokenStorage.new
      def initialize
        @lock = Mutex.new
        @bundle = nil
      end

      # Read the current bundle, if present.
      # @example
      #   Udibo::OAuth2::MemoryTokenStorage.new.get
      def get
        @lock.synchronize { @bundle }
      end

      # Replace the entire bundle.
      # @example
      #   bundle = Udibo::OAuth2::TokenBundle.new(access_token: Udibo::OAuth2::Secret.new("example"))
      #   Udibo::OAuth2::MemoryTokenStorage.new.set(bundle)
      def set(bundle)
        raise ArgumentError, "expected a token bundle" unless bundle.is_a?(TokenBundle)

        @lock.synchronize { @bundle = bundle }
        nil
      end

      # Discard the active bundle.
      # @example
      #   Udibo::OAuth2::MemoryTokenStorage.new.clear
      def clear
        @lock.synchronize { @bundle = nil }
      end
    end

    # Separate, single-session storage for a refresh credential.
    class MemoryRefreshTokenStorage
      # Start with an empty slot.
      # @example
      #   Udibo::OAuth2::MemoryRefreshTokenStorage.new
      def initialize
        @lock = Mutex.new
        @token = nil
      end

      # Read the current credential, if present.
      # @example
      #   Udibo::OAuth2::MemoryRefreshTokenStorage.new.get
      def get
        @lock.synchronize { @token }
      end

      # Replace a credential after sign-in or rotation.
      # @example
      #   Udibo::OAuth2::MemoryRefreshTokenStorage.new.set(Udibo::OAuth2::Secret.new("example"))
      def set(token)
        raise ArgumentError, "expected a refresh token" unless token.is_a?(Secret) && !token.expose.empty?

        @lock.synchronize { @token = token }
        nil
      end

      # Forget the current credential.
      # @example
      #   Udibo::OAuth2::MemoryRefreshTokenStorage.new.clear
      def clear
        @lock.synchronize { @token = nil }
      end
    end
  end
end
