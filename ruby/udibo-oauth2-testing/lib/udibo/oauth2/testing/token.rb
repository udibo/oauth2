# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Single-process test store. Save only credential digests and immutable bindings.
      # A lookup restores the current application records outside the transaction.
      class MemoryTokenStore
        StoredToken = Data.define(:access, :refresh, :client_id, :user_id, :code, :verifier, :fields)
        private_constant :StoredToken

        # Use the same directories and code stores as the grants under test.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        def initialize(clients:, users:, clock: Clock.new, codes: nil, devices: nil, claim_hook: nil)
          @claim_hook = claim_hook
          @claims = {}
          @clients = clients
          @users = users
          @clock = clock
          @codes = codes
          @devices = devices
          @access = {}
          @refresh = {}
          @revoked = {}
          @families = {}
          @issued = {}
          @lock = Mutex.new
        end

        # Save an access-only token.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   token = Udibo::OAuth2::Token.new(client: app, access_token: secret.new("a"))
        #   store.save(token)
        def save(token)
          raise ArgumentError, "use save_refresh_token" if token.is_a?(RefreshToken)

          entry = prepare(token)
          transaction { insert(entry) }
          token
        end

        # Save both credentials and their family metadata.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   pair = Udibo::OAuth2::RefreshToken.new(client: app, access_token: secret.new("a"),
        #                                         refresh_token: secret.new("r"))
        #   store.save_refresh_token(pair)
        def save_refresh_token(token)
          raise ArgumentError, "expected refresh pair" unless token.is_a?(RefreshToken)

          entry = prepare(token)
          transaction { insert(entry) }
          token
        end

        # Resolve an access credential only while its chain of subjects exists.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.get_token("unknown")
        def get_token(value)
          key = digest(value)
          entry = @lock.synchronize do
            current = @access[key]
            parent = current&.fields&.fetch(:exchanged_from)
            # @type var seen: Hash[String, bool]
            seen = {}
            while parent
              return if seen[parent]

              seen[parent] = true
              ancestor = @access[parent]
              return unless ancestor

              parent = ancestor.fields[:exchanged_from]
            end
            current
          end
          hydrate(entry, value, nil)
        end

        # Read a refresh credential without disclosing its access credential.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.get_refresh_token("unknown")
        def get_refresh_token(value)
          key = digest(value)
          hydrate(@lock.synchronize { @refresh[key] }, "", value)
        end

        # Read a revoked refresh credential for replay detection.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.get_revoked_refresh_token("unknown")
        def get_revoked_refresh_token(value)
          key = digest(value)
          hydrate(@lock.synchronize { @revoked[key] }, "", value)
        end

        # Remove both credentials and retain the refresh tombstone.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.revoke("unknown")
        def revoke(value, token_type: :access_token)
          key = digest(value)
          index = case token_type
                  when :access_token then @access
                  when :refresh_token then @refresh
                  else raise ArgumentError, "invalid token type"
                  end
          transaction { remove_live?(index[key]) }
        end

        # Replace exactly one live refresh credential and stamp the predecessor.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   pair = Udibo::OAuth2::RefreshToken.new(client: app, access_token: secret.new("a"),
        #                                         refresh_token: secret.new("r"))
        #   store.rotate(pair, pair)
        def rotate(current, successor)
          key = digest(current.refresh_token.expose)
          replacement = prepare(successor)
          raise ArgumentError, "expected refresh pair" unless replacement.refresh

          claim(:rotation, key) do
            previous = @refresh[key]
            next unless previous
            next if @families[previous.fields[:family_id]] || @families[replacement.fields[:family_id]]
            next unless previous.client_id == replacement.client_id && previous.user_id == replacement.user_id

            validate_insert(replacement)
            remove_live?(previous, rotated_at: @clock.now.getutc.freeze)
            publish(replacement)
            successor
          end
        end

        # Return whether the family still has an unexpired refresh token.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.live_refresh_token?("family")
        def live_refresh_token?(family_id)
          @lock.synchronize do
            now = @clock.now
            @refresh.each_value.any? do |entry|
              expiry = entry.fields[:refresh_token_expires_at]
              entry.fields[:family_id] == family_id && (expiry.nil? || now < expiry)
            end
          end
        end

        # Check the stored rotation time, ignoring timestamps supplied by callers.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   pair = Udibo::OAuth2::RefreshToken.new(client: app, access_token: secret.new("a"),
        #                                         refresh_token: secret.new("r"))
        #   store.within_replay_grace?(pair, grace_seconds: 1)
        def within_replay_grace?(token, grace_seconds:)
          key = digest(token.refresh_token.expose)
          @lock.synchronize do
            instant = @revoked[key]&.fields&.fetch(:rotated_at, nil)
            !instant.nil? && @clock.now - instant <= grace_seconds
          end
        end

        # Block new issuance into this family and end all live members.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.revoke_family("family")
        def revoke_family(family_id)
          transaction { end_family(family_id) }
        end

        # End all a user's tokens and families, including previously rotated families.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.revoke_by_user("owner")
        def revoke_by_user(user_id)
          transaction do
            records = (@access.values + @revoked.values).select { |entry| entry.user_id == user_id }
            families = records.filter_map { |entry| entry.fields[:family_id] }.uniq
            changed = families.map { |family| end_family(family) }.any?
            records.each { |entry| changed = true if remove_live?(@access[entry.access]) }
            changed
          end
        end

        # Match the presenting client and PKCE digest before revoking a code's descendants.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients)
        #   store.revoke_code("unknown")
        def revoke_code(code, client: nil, code_verifier_hash: nil)
          key = digest(code)
          id = client&.id
          transaction do
            records = @issued[key]
            next false unless records

            first = records.fetch(0)
            next false if id && id != first.client_id
            next false if code_verifier_hash && !verifier_matches?(first.verifier, code_verifier_hash)

            records.each do |entry|
              family = entry.fields[:family_id]
              end_family(family) if family
              remove_live?(@access[entry.access])
            end
            @issued.delete(key)
            true
          end
        end

        # Claim by the presented code. The supplied snapshot may carry a different code.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   codes = kit::MemoryAuthorizationCodeService.new(users: users, clients: clients)
        #   devices = kit::MemoryDeviceAuthorizationService.new(users: users, clients: clients)
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients, codes: codes, devices: devices)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   token = Udibo::OAuth2::Token.new(client: app, access_token: secret.new("a"))
        #   user = users.add(Data.define(:id).new("owner"))
        #   record = Udibo::OAuth2::AuthorizationCode.new(code: secret.new("d"), expires_at: codes.expires_at,
        #                                                 client: app, user: user)
        #   store.exchange_code("d", authorization: record, token: token)
        def exchange_code(code, authorization:, token:)
          codes = @codes || raise(ArgumentError, "missing code service")
          raise ArgumentError, "expected authorization code" unless authorization.is_a?(AuthorizationCode)

          exchange(:code, digest(code), prepare(token, presented: code), token) { codes.revoke(code) }
        end

        # Claim by the presented device credential and publish the prepared token.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   codes = kit::MemoryAuthorizationCodeService.new(users: users, clients: clients)
        #   devices = kit::MemoryDeviceAuthorizationService.new(users: users, clients: clients)
        #   store = kit::MemoryTokenStore.new(users: users, clients: clients, codes: codes, devices: devices)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   token = Udibo::OAuth2::Token.new(client: app, access_token: secret.new("a"))
        #   record = Udibo::OAuth2::DeviceAuthorization.new(device_code: secret.new("d"), user_code: secret.new("u"),
        #                                                   client: app, expires_at: devices.expires_at(client: app))
        #   store.exchange_device_code("d", authorization: record, token: token)
        def exchange_device_code(code, authorization:, token:)
          devices = @devices || raise(ArgumentError, "missing device service")
          raise ArgumentError, "expected device authorization" unless authorization.is_a?(DeviceAuthorization)

          exchange(:device, digest(code), prepare(token), token) { devices.revoke(device_code: code) }
        end

        private

        def transaction(&)
          @lock.synchronize { Thread.handle_interrupt(Exception => :never, &) }
        end

        # Reserve only the presented credential. The fixture can pause or fail
        # this claim before the atomic publication transaction. Nothing is
        # consumed until the transaction succeeds, including on interruption.
        def claim(kind, key, &)
          index = [kind, key]
          owned = ConditionVariable.new
          begin
            @claim_hook&.call(:before, kind)
            @lock.synchronize do
              while (other = @claims[index])
                other.wait(@lock)
              end
              @claims[index] = owned
            end
            @claim_hook&.call(:claimed, kind)
            transaction(&)
          ensure
            @lock.synchronize do
              if @claims[index].equal?(owned)
                @claims.delete(index)
                owned.broadcast
              end
            end
          end
        end

        def digest(value)
          OpenSSL::Digest::SHA256.hexdigest(value).freeze
        end

        def verifier_matches?(expected, presented)
          expected && !expected.empty? && OpenSSL.fixed_length_secure_compare(digest(expected), digest(presented))
        end

        def prepare(token, presented: nil)
          raw = token.access_token.expose
          raise ArgumentError, "empty access token" if raw.empty?

          fields = { access_token_expires_at: token.access_token_expires_at, resource: token.resource,
                     scope: token.scope, authentication_context: token.authentication_context,
                     actor: token.actor, exchanged_from: token.exchanged_from, confirmation: token.confirmation }
          refresh = nil
          if token.is_a?(RefreshToken)
            raise ArgumentError, "empty refresh token" if token.refresh_token.expose.empty?

            refresh = digest(token.refresh_token.expose)
            fields.merge!(family_id: token.family_id, family_created_at: token.family_created_at,
                          refresh_token_expires_at: token.refresh_token_expires_at, refresh_scope: token.refresh_scope)
          end
          code = presented || token.code&.expose
          StoredToken.new(digest(raw), refresh, token.client.id.dup.freeze, token.user&.id&.dup.freeze,
                          code && digest(code), token.code_verifier_hash, fields.freeze)
        end

        def hydrate(entry, access, refresh)
          return unless entry

          client = @clients.get(entry.client_id)
          user = @users.get(entry.user_id) if entry.user_id
          return unless client && (!entry.user_id || user)

          if entry.refresh
            RefreshToken.new(access_token: Secret.new(access), refresh_token: Secret.new(refresh || ""),
                             client: client, user: user, **entry.fields)
          else
            Token.new(access_token: Secret.new(access), client: client, user: user, **entry.fields)
          end
        end

        def exchange(kind, key, entry, token)
          success = CodeExchange.new(:exchanged, token: token)
          claimed = CodeExchange.new(:claimed)
          claim(kind, key) do
            validate_insert(entry)
            next claimed unless yield

            publish(entry)
            success
          end
        end

        def validate_insert(entry)
          if @access.key?(entry.access) || (entry.refresh && (@refresh.key?(entry.refresh) || @revoked.key?(entry.refresh)))
            raise ArgumentError, "duplicate credential"
          end
        end

        def insert(entry)
          validate_insert(entry)
          publish(entry)
        end

        def publish(entry)
          (@issued[entry.code] ||= []) << entry if entry.code
          if entry.refresh
            if @families[entry.fields[:family_id]]
              @revoked[entry.refresh] = entry
              return
            end
            @refresh[entry.refresh] = entry
          end
          @access[entry.access] = entry
        end

        def remove_live?(entry, rotated_at: nil)
          return false unless entry

          @access.delete(entry.access)
          if entry.refresh
            @refresh.delete(entry.refresh)
            entry = entry.with(fields: entry.fields.merge(rotated_at: rotated_at).freeze) if rotated_at
            @revoked[entry.refresh] = entry
          end
          true
        end

        def end_family(family)
          @families[family] = true
          changed = false
          @refresh.each_value do |entry|
            changed = remove_live?(entry) if entry.fields[:family_id] == family
          end
          changed
        end
      end
    end
  end
end
