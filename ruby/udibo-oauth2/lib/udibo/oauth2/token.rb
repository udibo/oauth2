# frozen_string_literal: true

module Udibo
  module OAuth2
    # An access token and its authorization bindings.
    class Token
      # Frozen claims from a remote reader, when available.
      # @example
      #   app = Data.define(:id).new("app")
      #   credential = Udibo::OAuth2::Secret.new("example")
      #   Udibo::OAuth2::Token.new(client: app, access_token: credential).claims
      attr_reader :claims

      # Presented access credential, empty on refresh lookup.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).access_token
      attr_reader :access_token

      # Application that received the token.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).client
      attr_reader :client

      # Subject, absent for client-only issuance.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).user
      attr_reader :user

      # Exclusive access deadline.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).access_token_expires_at
      attr_reader :access_token_expires_at

      # Granted permissions.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).scope
      attr_reader :scope

      # Exact resource indicator.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).resource
      attr_reader :resource

      # RFC 8693 actor chain.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).actor
      attr_reader :actor

      # Proof-of-possession binding.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).confirmation
      attr_reader :confirmation

      # Authentication event claims.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).authentication_context
      attr_reader :authentication_context

      # SHA-256 hex digest of the parent access token.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).exchanged_from
      attr_reader :exchanged_from

      # Authorization code at issuance only.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).code
      attr_reader :code

      # PKCE verifier digest at issuance only.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value).code_verifier_hash
      attr_reader :code_verifier_hash

      # Freeze protocol bindings while retaining the application models.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::Token.new(client: app, access_token: value)
      def initialize(access_token:, client:, user: nil, claims: nil, access_token_expires_at: nil, scope: nil, resource: nil,
                     actor: nil,
                     confirmation: nil, authentication_context: nil, exchanged_from: nil, code: nil, code_verifier_hash: nil)
        raise ArgumentError, "invalid credential" unless access_token.is_a?(Secret) && (code.nil? || code.is_a?(Secret))
        raise ArgumentError, "invalid client id" unless client.id.is_a?(String) && !client.id.empty?
        raise ArgumentError, "invalid user id" if user && !(user.id.is_a?(String) && !user.id.empty?)
        raise ArgumentError, "invalid scope" if scope && !scope.is_a?(Scope)

        @claims = claims && JSON.parse(JSON.generate(claims), freeze: true)
        @access_token = access_token
        @client = client
        @user = user
        @access_token_expires_at = access_token_expires_at&.getutc&.freeze
        @scope = scope
        @resource = resource&.dup&.freeze
        @actor = actor && JSON.parse(JSON.generate(actor), freeze: true)
        @confirmation = confirmation && JSON.parse(JSON.generate(confirmation), freeze: true)
        @authentication_context = authentication_context && JSON.parse(JSON.generate(authentication_context), freeze: true)
        @exchanged_from = exchanged_from&.dup&.freeze
        @code = code
        @code_verifier_hash = code_verifier_hash&.dup&.freeze
        freeze
      end
    end

    # An access and refresh pair with rotation metadata.
    class RefreshToken < Token
      # Refresh credential, empty on access lookup.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value).refresh_token
      attr_reader :refresh_token

      # Exclusive refresh deadline.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value).refresh_token_expires_at
      attr_reader :refresh_token_expires_at

      # Refresh rotation family.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value).family_id
      attr_reader :family_id

      # Original family issuance time.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value).family_created_at
      attr_reader :family_created_at

      # Original refresh permissions, or nil when the access scope applies.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value).refresh_scope
      attr_reader :refresh_scope

      # Time the predecessor was rotated out.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value).rotated_at
      attr_reader :rotated_at

      # Freeze protocol bindings while retaining the application models.
      # @example
      #   value = Udibo::OAuth2::Secret.new("example")
      #   app = Data.define(:id).new("app")
      #   Udibo::OAuth2::RefreshToken.new(client: app, access_token: value, refresh_token: value)
      def initialize(refresh_token:, refresh_token_expires_at: nil, family_id: nil, family_created_at: nil, rotated_at: nil,
                     refresh_scope: nil, **)
        raise ArgumentError, "invalid refresh credential" unless refresh_token.is_a?(Secret)

        raise ArgumentError, "invalid refresh scope" unless refresh_scope.nil? || refresh_scope.is_a?(Scope)

        @refresh_scope = refresh_scope
        @refresh_token = refresh_token
        @refresh_token_expires_at = refresh_token_expires_at&.getutc&.freeze
        @family_id = family_id&.dup&.freeze
        @family_created_at = family_created_at&.getutc&.freeze
        @rotated_at = rotated_at&.getutc&.freeze
        super(**)
      end
    end

    # Read an access token, returning nil for an unknown credential.
    module TokenReader
    end

    # Save access tokens and revoke credentials atomically.
    module TokenStore
    end

    # Rotate refresh credentials and retain revoked-token evidence.
    module RefreshTokenStore
    end

    # Exchange a presented authorization code in one atomic commit.
    module AuthorizationCodeTokenStore
    end

    # Exchange a presented device code in one atomic commit.
    module DeviceCodeTokenStore
    end

    # Explicit result of an atomic store exchange.
    class CodeExchange
      # One of :exchanged, :claimed or :refused.
      # @example
      #   Udibo::OAuth2::CodeExchange.new(:claimed).outcome
      attr_reader :outcome

      # Issued token on successful exchange only.
      # @example
      #   Udibo::OAuth2::CodeExchange.new(:claimed).token
      attr_reader :token

      # Store error on refusal only.
      # @example
      #   Udibo::OAuth2::CodeExchange.new(:claimed).error
      attr_reader :error

      # Reject impossible combinations before a commit.
      # @example
      #   Udibo::OAuth2::CodeExchange.new(:refused, error: Udibo::OAuth2::Error.new(code: "invalid_grant"))
      def initialize(outcome, token: nil, error: nil)
        valid = case outcome
                when :exchanged then token.is_a?(Token) && error.nil?
                when :claimed then token.nil? && error.nil?
                when :refused then token.nil? && error.is_a?(StandardError)
                end
        raise ArgumentError, "invalid exchange result" unless valid

        @outcome = outcome
        @token = token
        @error = error
        freeze
      end
    end
  end
end
