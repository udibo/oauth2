# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # In-memory user fixture. Use only synthetic credentials in tests.
      class MemoryUserService
        # Build a fresh user directory.
        # @example
        #   Udibo::OAuth2::Testing::MemoryUserService.new
        def initialize
          @lock = Mutex.new
          @users = {}
          @credentials = {}
        end

        # Register a user and optional password for the test fixture.
        # @example
        #   users = Udibo::OAuth2::Testing::MemoryUserService.new
        #   users.add(Data.define(:id).new("user"))
        def add(user, username: nil, password: nil)
          id = user.id
          raise ArgumentError, "expected a user id" unless id.is_a?(String) && !id.empty?
          raise ArgumentError, "supply both login fields" unless username.nil? == password.nil?
          raise ArgumentError, "empty password" if password&.expose&.empty?

          @lock.synchronize do
            raise ArgumentError, "duplicate user" if @users.key?(id) || @credentials.key?(username)

            @credentials[username] = [user, password] if username && password
            @users[id] = user
          end
        end

        # Look up a registered user.
        # @example
        #   Udibo::OAuth2::Testing::MemoryUserService.new.get("unknown")
        def get(id)
          @lock.synchronize { @users[id] }
        end

        # Resolve a username and password without following a failed lookup.
        # @example
        #   Udibo::OAuth2::Testing::MemoryUserService.new.get_authenticated("unknown", "input")
        def get_authenticated(username, password)
          return if password.empty? || password == "[REDACTED]"

          record = @lock.synchronize { @credentials[username] }
          record.first if record&.last&.matches?(password)
        end
      end

      # A thread-safe client registry for tests. Public clients have no secret.
      class MemoryClientService
        # Supply the store that resolves optional service accounts.
        # @example
        #   Udibo::OAuth2::Testing::MemoryClientService.new
        def initialize(users: MemoryUserService.new)
          @users = users
          @lock = Mutex.new
          @clients = {}
        end

        # Publish a client and its credential and owner in a single operation.
        # @example
        #   clients = Udibo::OAuth2::Testing::MemoryClientService.new
        #   clients.add(Data.define(:id).new("public"))
        def add(client, secret: nil, owner_user_id: nil)
          id = client.id
          raise ArgumentError, "expected a client id" unless id.is_a?(String) && !id.empty?
          raise ArgumentError, "empty secret" if secret&.expose&.empty?

          owner = owner_user_id&.dup&.freeze
          @lock.synchronize do
            raise ArgumentError, "duplicate client" if @clients.key?(id)

            @clients[id] = [client, secret, owner]
          end
          client
        end

        # Retrieve the application model, without its credentials.
        # @example
        #   Udibo::OAuth2::Testing::MemoryClientService.new.get("unknown")
        def get(id)
          @lock.synchronize { @clients[id]&.first }
        end

        # Authenticate a confidential client, or accept a public client with no credential.
        # @example
        #   Udibo::OAuth2::Testing::MemoryClientService.new.get_authenticated("unknown")
        def get_authenticated(id, secret = nil)
          return if secret == "[REDACTED]"

          record = @lock.synchronize { @clients[id] }
          return unless record

          client, stored, = record
          return client if !stored && (secret.nil? || secret.empty?)

          client if stored && secret && stored.matches?(secret)
        end

        # Return the configured service account, when present.
        # @example
        #   clients = Udibo::OAuth2::Testing::MemoryClientService.new
        #   clients.get_user(Data.define(:id).new("unknown"))
        def get_user(client)
          id = client.id
          owner = @lock.synchronize { @clients[id]&.last }
          @users.get(owner) if owner
        end
      end
    end
  end
end
