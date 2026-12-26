# frozen_string_literal: true

require "securerandom"

module Udibo
  module OAuth2
    # A code and its authorization bindings. Applications supply their own user and client models.
    class AuthorizationCode
      # Opaque one-time credential.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).code
      attr_reader :code

      # Exclusive UTC expiry instant.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).expires_at
      attr_reader :expires_at

      # Registered application.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).client
      attr_reader :client

      # User whose id is the subject.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).user
      attr_reader :user

      # Granted permissions.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).scope
      attr_reader :scope

      # Exact URI supplied at authorization.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).redirect_uri
      attr_reader :redirect_uri

      # PKCE challenge bound to the request.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).challenge
      attr_reader :challenge

      # Verifier transformation selected at authorization.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).challenge_method
      attr_reader :challenge_method

      # Client nonce for the ID token.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).nonce
      attr_reader :nonce

      # Authentication event claims.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).authentication_context
      attr_reader :authentication_context

      # Exact requested resource indicator.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).resource
      attr_reader :resource

      # Optional RFC 9449 section 10 key thumbprint for storage.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).dpop_jkt
      attr_reader :dpop_jkt

      # RFC 8693 delegation chain.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user")).actor
      attr_reader :actor

      # Snapshot protocol fields, retaining application model identity.
      # @example
      #   model = Data.define(:id)
      #   Udibo::OAuth2::AuthorizationCode.new(code: Udibo::OAuth2::Secret.new("example"), expires_at: Time.at(1),
      #                                       client: model.new("client"), user: model.new("user"))
      def initialize(code:, expires_at:, client:, user:, scope: nil, redirect_uri: nil, challenge: nil,
                     challenge_method: nil, nonce: nil, authentication_context: nil, resource: nil, actor: nil,
                     dpop_jkt: nil)
        raise ArgumentError, "invalid code" unless code.is_a?(Secret) && !code.expose.empty?
        raise ArgumentError, "invalid user id" unless user.id.is_a?(String) && !user.id.empty?
        raise ArgumentError, "invalid client id" unless client.id.is_a?(String) && !client.id.empty?

        @code = code
        @expires_at = expires_at.getutc.freeze
        @client = client
        @user = user
        @scope = scope
        @redirect_uri = redirect_uri&.dup&.freeze
        @challenge = challenge&.dup&.freeze
        @challenge_method = challenge_method&.dup&.freeze
        @nonce = nonce&.dup&.freeze
        @authentication_context = authentication_context && JSON.parse(JSON.generate(authentication_context), freeze: true)
        @resource = resource&.dup&.freeze
        @dpop_jkt = dpop_jkt&.dup&.freeze
        @actor = actor && JSON.parse(JSON.generate(actor), freeze: true)
        freeze
      end
    end

    # A store implements save, get and an atomic revoke. Inherit the optional
    # defaults for random code generation and a clock-based lifetime.
    class AuthorizationCodeService
      # Configure the authorization-code lifetime in seconds.
      # @example
      #   Udibo::OAuth2::AuthorizationCodeService.new(lifetime_seconds: 300)
      def initialize(clock: Clock.new, lifetime_seconds: 600, **removed)
        raise ArgumentError, "unknown keyword. Use lifetime_seconds:" unless removed.empty?
        raise ArgumentError, "invalid lifetime" unless lifetime_seconds.is_a?(Integer) && lifetime_seconds.positive?

        @clock = clock
        @lifetime = lifetime_seconds
      end

      # Implement the full store signature so applications can override either policy.
      # rubocop:disable Lint/UnusedMethodArgument
      # Generate an independent random credential.
      # @example
      #   Udibo::OAuth2::AuthorizationCodeService.new.generate_code
      def generate_code(client: nil, user: nil, scope: nil)
        Secret.new(SecureRandom.uuid)
      end

      # Compute the exclusive expiry instant.
      # @example
      #   Udibo::OAuth2::AuthorizationCodeService.new.expires_at
      def expires_at(client: nil, user: nil, scope: nil)
        @clock.now + @lifetime
      end
      # rubocop:enable Lint/UnusedMethodArgument
    end
  end
end
