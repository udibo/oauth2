# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Digest-indexed test store. The exchange validates expiry before claiming the code.
      class MemoryAuthorizationCodeService < AuthorizationCodeService
        # Internal persistence record containing ids and public bindings.
        StoredCode = Data.define(:client_id, :user_id, :expires_at, :fields)
        private_constant :StoredCode

        # Resolve live application models through the supplied directories.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   kit::MemoryAuthorizationCodeService.new(clients: kit::MemoryClientService.new, users: kit::MemoryUserService.new)
        def initialize(clients:, users:, clock: Clock.new, lifetime_seconds: 600, **removed)
          raise ArgumentError, "unknown keyword. Use lifetime_seconds:" unless removed.empty?

          super(clock: clock, lifetime_seconds: lifetime_seconds)
          @clients = clients
          @users = users
          @codes = {}
          @lock = Mutex.new
        end

        # Persist a new code without retaining the credential or application models.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   store = kit::MemoryAuthorizationCodeService.new(clients: kit::MemoryClientService.new,
        #                                                users: kit::MemoryUserService.new)
        #   model = Data.define(:id)
        #   store.save(Udibo::OAuth2::AuthorizationCode.new(code: store.generate_code, expires_at: store.expires_at,
        #                                                  client: model.new("app"), user: model.new("user")))
        def save(record)
          index = OpenSSL::Digest::SHA256.digest(record.code.expose)
          fields = {
            scope: record.scope, redirect_uri: record.redirect_uri,
            challenge: record.challenge, challenge_method: record.challenge_method, nonce: record.nonce,
            authentication_context: record.authentication_context, resource: record.resource, actor: record.actor,
            dpop_jkt: record.dpop_jkt
          }
          stored = StoredCode.new(record.client.id.dup.freeze, record.user.id.dup.freeze, record.expires_at, fields.freeze)
          @lock.synchronize do
            raise ArgumentError, "duplicate code" if @codes.key?(index)

            @codes[index] = stored
          end
          record
        end

        # Look up the presented code without consuming it.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   store = kit::MemoryAuthorizationCodeService.new(clients: kit::MemoryClientService.new,
        #                                                users: kit::MemoryUserService.new)
        #   store.get("unknown")
        def get(code)
          return if code.empty? || code == "[REDACTED]"

          index = OpenSSL::Digest::SHA256.digest(code)
          stored = @lock.synchronize { @codes[index] }
          return unless stored

          client = @clients.get(stored.client_id)
          user = @users.get(stored.user_id)
          return unless client && user

          AuthorizationCode.new(code: Secret.new(code), client: client, user: user, expires_at: stored.expires_at,
                                **stored.fields)
        end

        # Delete atomically and return true only to the winning caller.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   store = kit::MemoryAuthorizationCodeService.new(clients: kit::MemoryClientService.new,
        #                                                users: kit::MemoryUserService.new)
        #   store.revoke("unknown")
        def revoke(code)
          index = OpenSSL::Digest::SHA256.digest(code)
          @lock.synchronize { !@codes.delete(index).nil? }
        end
      end
    end
  end
end
