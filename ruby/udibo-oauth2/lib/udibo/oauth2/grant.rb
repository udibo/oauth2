# frozen_string_literal: true

module Udibo
  module OAuth2
    # Token issuance for built-in and application grants. A custom grant must
    # authorize the request and approve scope before generating any tokens.
    class Grant
      # Declare required service methods for validation at server construction.
      # @example
      #   Udibo::OAuth2::Grant.service_requirements(allow_refresh_token: true, extra: {users: [:get]})
      def self.service_requirements(allow_refresh_token: false, extra: {})
        requirements = { clients: [:get_authenticated], tokens: [:save],
                         policy: %i[accepted_scope access_token_expires_at], generator: [:generate_access_token] }
        if allow_refresh_token
          requirements.fetch(:tokens) << :save_refresh_token
          requirements.fetch(:policy).push(:refresh_token_expires_at, :refresh_token_family_expires_at)
          requirements.fetch(:generator) << :generate_refresh_token
        end
        extra.each { |name, methods| requirements[name] = requirements.fetch(name, []) | methods }
        requirements.transform_values(&:freeze).freeze
      end

      # Configure issuance without binding the grant to a particular storage driver.
      # @example
      #   Udibo::OAuth2::Grant.new(allow_refresh_token: true)
      def initialize(clock: Clock.new, allow_refresh_token: false, policy: TokenPolicy.new(clock: clock),
                     generator: TokenGenerator.new)
        raise ArgumentError unless [true, false].include?(allow_refresh_token)

        @refresh = allow_refresh_token
        @clock = clock
        @policy = policy
        @generator = generator
        freeze
      end

      # Return the earlier deadline before signing a token.
      # @example
      #   Udibo::OAuth2::Grant.cap_at_family_expiry(Time.at(50), Time.at(30))
      def self.cap_at_family_expiry(expiry, ceiling)
        [expiry, ceiling].compact.min
      end

      # Bind token extensions to a verified proof key.
      # @example
      #   Udibo::OAuth2::Grant.binding_extensions(jkt: "example")
      def self.binding_extensions(jkt: nil, actor: nil)
        raise ArgumentError, "empty proof thumbprint" if jkt && jkt.empty?

        { "actor" => actor, "confirmation" => jkt && { "jkt" => jkt.dup.freeze }.freeze }.compact.freeze
      end

      # Generate credentials without touching the store. Pass the original family
      # time and id on rotation. The family deadline also caps signed access tokens.
      # @example
      #   client = Data.define(:id).new("app")
      #   Udibo::OAuth2::Grant.new.generate_token(client: client, scope: Udibo::OAuth2::Scope.parse("read"))
      def generate_token(client:, user: nil, scope: nil, authentication_context: nil, resource: nil, actor: nil,
                         jkt: nil, family_expires_at: nil, family_created_at: nil, family_id: nil,
                         exchanged_from: nil, code_verifier_hash: nil, refresh_scope: scope)
        if refresh_scope != scope && (!(family_created_at || family_id) ||
                                      (scope && !Scope.satisfied?(granted: refresh_scope, required: scope)))
          raise Error.new(code: "invalid_scope")
        end

        context = user && authentication_context
        extensions = Grant.binding_extensions(jkt: jkt, actor: actor)
        ceiling = family_expires_at
        refresh = @refresh && user && !actor && !exchanged_from
        if refresh && user
          created = family_created_at || @clock.now
          maximum = @policy.refresh_token_family_expires_at(client: client, user: user, scope: refresh_scope,
                                                            family_created_at: created)
          ceiling = Grant.cap_at_family_expiry(maximum, ceiling)
          deadline = @policy.refresh_token_expires_at(client: client, user: user, scope: refresh_scope)
          expires = Grant.cap_at_family_expiry(deadline, ceiling)
          raise Error.new(code: "invalid_grant") if Expiry.stored?(now: @clock.now, expires_at: expires)
        end
        expiry = Grant.cap_at_family_expiry(@policy.access_token_expires_at(client: client, user: user, scope: scope),
                                            ceiling)
        # JWT generators require the registered client signing and format fields.
        # @type var recipient: untyped
        recipient = client
        access = @generator.generate_access_token(client: recipient, user: user, scope: scope, expires_at: expiry,
                                                  authentication_context: context, resource: resource,
                                                  extensions: extensions)
        raise Error.new(code: "server_error") if access.expose.empty?

        fields = { user: user, scope: scope, access_token_expires_at: expiry,
                   authentication_context: context, actor: actor, exchanged_from: exchanged_from, resource: resource,
                   confirmation: extensions["confirmation"], code_verifier_hash: code_verifier_hash }
        return Token.new(access_token: access, client: client, **fields) unless refresh && user

        credential = @generator.generate_refresh_token(client: client, user: user, scope: refresh_scope)
        raise Error.new(code: "server_error") if credential.expose.empty?

        RefreshToken.new(access_token: access, client: client, **fields, refresh_token: credential,
                         refresh_token_expires_at: expires, refresh_scope: refresh_scope == scope ? nil : refresh_scope,
                         family_created_at: created, family_id: family_id || SecureRandom.uuid)
      end

      # Persist a new grant. Exchanges and rotation use their own atomic operations.
      # @example
      #   kit = Udibo::OAuth2::Testing
      #   users = kit::MemoryUserService.new
      #   clients = kit::MemoryClientService.new(users: users)
      #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
      #   client = clients.add(Data.define(:id).new("app"))
      #   Udibo::OAuth2::Grant.save_issued_token(store, Udibo::OAuth2::Grant.new.generate_token(client: client))
      def self.save_issued_token(store, token)
        return store.save(token) unless token.is_a?(RefreshToken)

        # The server checks this slice when enabling refresh issuance.
        # @type var refresh_store: untyped
        refresh_store = store
        refresh_store.save_refresh_token(token)
      end
    end
  end
end
