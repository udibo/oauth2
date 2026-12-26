# frozen_string_literal: true

require "securerandom"

module Udibo
  module OAuth2
    # Default policy for an application that accepts all validated scopes.
    # A custom policy returns :accept, :reject, or a replacement Scope.
    class TokenPolicy
      # Set positive lifetimes in seconds. An absent maximum leaves the family uncapped.
      # @example
      #   Udibo::OAuth2::TokenPolicy.new(access_token_lifetime_seconds: 900)
      def initialize(clock: Clock.new, access_token_lifetime_seconds: 3600, refresh_token_lifetime_seconds: 1_209_600,
                     refresh_token_max_lifetime_seconds: nil, **removed)
        unless removed.empty?
          raise ArgumentError,
                "unknown keyword. Use access_token_lifetime_seconds:, refresh_token_lifetime_seconds:, " \
                "refresh_token_max_lifetime_seconds:"
        end

        [access_token_lifetime_seconds, refresh_token_lifetime_seconds, refresh_token_max_lifetime_seconds].each do |seconds|
          next if seconds.is_a?(Integer) && seconds.positive?
          next if seconds.nil? && access_token_lifetime_seconds && refresh_token_lifetime_seconds

          raise ArgumentError, "invalid token lifetime"
        end
        if refresh_token_max_lifetime_seconds && refresh_token_lifetime_seconds > refresh_token_max_lifetime_seconds
          raise ArgumentError, "refresh token lifetime exceeds family maximum"
        end

        @clock = clock
        @access = access_token_lifetime_seconds
        @refresh = refresh_token_lifetime_seconds
        @maximum = refresh_token_max_lifetime_seconds
        freeze
      end

      # rubocop:disable Lint/UnusedMethodArgument
      # Grant the requested scope unchanged.
      # @example
      #   Udibo::OAuth2::TokenPolicy.new.accepted_scope(client: Data.define(:id).new("app"))
      def accepted_scope(client:, user: nil, scope: nil)
        :accept
      end

      # Compute the absolute access deadline, including for client credentials.
      # @example
      #   Udibo::OAuth2::TokenPolicy.new.access_token_expires_at(client: Data.define(:id).new("app"))
      def access_token_expires_at(client:, user: nil, scope: nil)
        @clock.now + @access
      end

      # Compute a refresh deadline before applying a possible family cap.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::TokenPolicy.new.refresh_token_expires_at(client: model.new("app"), user: model.new("user"))
      def refresh_token_expires_at(client:, user:, scope: nil)
        @clock.now + @refresh
      end

      # Anchor the family's maximum lifetime to initial issuance across rotations.
      # @example
      #   policy = Udibo::OAuth2::TokenPolicy.new(refresh_token_max_lifetime_seconds: 2_592_000)
      #   policy.refresh_token_family_expires_at(client: Data.define(:id).new("app"), family_created_at: Time.at(0))
      def refresh_token_family_expires_at(client:, family_created_at:, user: nil, scope: nil)
        maximum = @maximum
        family_created_at + maximum if maximum
      end
      # rubocop:enable Lint/UnusedMethodArgument
    end

    # Opaque generator. Custom implementations accept the same request keywords.
    class TokenGenerator
      # Supply a cryptographically secure UUID source. Use deterministic sources only in tests.
      # @example
      #   Udibo::OAuth2::TokenGenerator.new(random: SecureRandom)
      def initialize(random: SecureRandom)
        @random = random
      end

      # rubocop:disable Lint/UnusedMethodArgument
      # Generate a fresh opaque access credential, including for a client without a user.
      # @example
      #   Udibo::OAuth2::TokenGenerator.new.generate_access_token(client: Data.define(:id).new("app"))
      def generate_access_token(client:, user: nil, scope: nil, authentication_context: nil, expires_at: nil,
                                resource: nil, extensions: nil)
        Secret.new((@random || SecureRandom).uuid)
      end

      # Generate a refresh credential independent of the access token.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::TokenGenerator.new.generate_refresh_token(client: model.new("app"), user: model.new("user"))
      def generate_refresh_token(client:, user:, scope: nil)
        Secret.new((@random || SecureRandom).uuid)
      end
      # rubocop:enable Lint/UnusedMethodArgument
    end
  end
end
