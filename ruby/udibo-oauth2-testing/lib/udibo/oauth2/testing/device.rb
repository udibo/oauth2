# frozen_string_literal: true

module Udibo
  module OAuth2
    module Testing
      # Two digest indexes over immutable records. Decisions and deletion compare
      # and replace the same record, even when callers use different indexes.
      class MemoryDeviceAuthorizationService
        StoredDevice = Data.define(:device, :code, :client_id, :user_id, :expires_at, :scope, :interval, :last_polled,
                                   :denied)
        ALPHABET = "BCDFGHJKLMNPQRSTVWXYZ23456789"
        private_constant :StoredDevice, :ALPHABET

        # Lifetime in seconds.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   store.lifetime_seconds
        attr_reader :lifetime_seconds

        # Initial polling interval in seconds.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   store.interval_seconds
        attr_reader :interval_seconds

        # Configure the client and user directories used to restore records.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   store
        def initialize(clients:, users:, clock: Clock.new, lifetime_seconds: 1800, interval_seconds: 5, **removed)
          raise ArgumentError, "unknown keyword. Use lifetime_seconds:, interval_seconds:" unless removed.empty?
          raise ArgumentError, "invalid duration" unless [lifetime_seconds, interval_seconds].all? do |n|
            n.is_a?(Integer) && n.positive?
          end

          @clients = clients
          @users = users
          @clock = clock
          @lifetime_seconds = lifetime_seconds
          @interval_seconds = interval_seconds
          @devices = {}
          @codes = {}
          @lock = Mutex.new
        end

        # rubocop:disable Lint/UnusedMethodArgument
        # Generate a high-entropy device credential.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   store.generate_device_code(client: app)
        def generate_device_code(client:, scope: nil)
          Secret.new(SecureRandom.uuid)
        end

        # Generate two groups of four characters from an unambiguous alphabet.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   store.generate_user_code(client: app)
        def generate_user_code(client:, scope: nil)
          Secret.new(Array.new(2) { Array.new(4) { ALPHABET[SecureRandom.random_number(ALPHABET.size)] }.join }.join("-"))
        end

        # Return the deadline for the pending decision.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   store.expires_at(client: app)
        def expires_at(client:, scope: nil)
          @clock.now + lifetime_seconds
        end
        # rubocop:enable Lint/UnusedMethodArgument

        # Save both credential digests as one operation.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   store.save(Udibo::OAuth2::DeviceAuthorization.new(client: app, expires_at: store.expires_at(client: app),
        #                                                    device_code: secret.new("d"), user_code: secret.new("u")))
        def save(record)
          device = record.device_code.expose
          code = record.user_code.expose
          raise ArgumentError, "both codes required" if device.empty? || code.empty?

          entry = StoredDevice.new(digest(device), digest(code), record.client.id.dup.freeze, record.user&.id&.dup.freeze,
                                   record.expires_at, record.scope, record.interval, record.last_polled, record.denied)
          @lock.synchronize do
            raise ArgumentError, "duplicate code" if @devices.key?(entry.device) || @codes.key?(entry.code)

            @devices[entry.device] = @codes[entry.code] = entry
          end
          record
        end

        # Read the device-facing view. The other credential is never retained.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   store.get_by_device_code("unknown")
        def get_by_device_code(code)
          key = digest(code)
          hydrate(@lock.synchronize { @devices[key] }, code, nil)
        end

        # Read the user-facing view without disclosing the device credential.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   store.get_by_user_code("unknown")
        def get_by_user_code(code)
          key = digest(code)
          hydrate(@lock.synchronize { @codes[key] }, nil, code)
        end

        # Approve a pending authorization once, optionally narrowing scope.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   user = users.add(Data.define(:id).new("me"))
        #   secret = Udibo::OAuth2::Secret
        #   store.save(Udibo::OAuth2::DeviceAuthorization.new(client: app, expires_at: store.expires_at(client: app),
        #                                                    device_code: secret.new("d"), user_code: secret.new("u")))
        #   store.approve(user_code: "u", user: user)
        def approve(user:, scope: nil, device_code: nil, user_code: nil)
          id = user.id.dup.freeze
          change(device_code, user_code, decide: true) do |old|
            if scope && !Scope.satisfied?(granted: old.scope, required: scope)
              raise DeviceDecisionError, "scope exceeds request"
            end

            old.with(user_id: id, scope: scope || old.scope)
          end
        end

        # Deny a pending authorization once.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   store.save(Udibo::OAuth2::DeviceAuthorization.new(client: app, expires_at: store.expires_at(client: app),
        #                                                    device_code: secret.new("d"), user_code: secret.new("u")))
        #   store.deny(user_code: "u")
        def deny(device_code: nil, user_code: nil)
          change(device_code, user_code, decide: true) { |old| old.with(denied: true) }
        end

        # Change the polling interval and record the poll at the injected time.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   app = clients.add(Data.define(:id).new("app"))
        #   secret = Udibo::OAuth2::Secret
        #   store.save(Udibo::OAuth2::DeviceAuthorization.new(client: app, expires_at: store.expires_at(client: app),
        #                                                    device_code: secret.new("d"), user_code: secret.new("u")))
        #   store.update_last_polled(device_code: "d", interval: 10)
        def update_last_polled(interval:, device_code: nil, user_code: nil)
          change(device_code, user_code) { |old| old.with(interval: interval, last_polled: @clock.now.getutc.freeze) }
        end

        # Remove both keys and answer true to the caller that claimed the record.
        # @example
        #   kit = Udibo::OAuth2::Testing
        #   users = kit::MemoryUserService.new
        #   clients = kit::MemoryClientService.new
        #   store = kit::MemoryDeviceAuthorizationService.new(clients: clients, users: users)
        #   store.revoke(device_code: "unknown")
        def revoke(device_code: nil, user_code: nil)
          index, key = lookup(device_code, user_code)
          @lock.synchronize do
            entry = index[key]
            return false unless entry

            @devices.delete(entry.device)
            @codes.delete(entry.code)
            true
          end
        end

        private

        def digest(value)
          OpenSSL::Digest::SHA256.digest(value).freeze
        end

        def lookup(device, code)
          raise ArgumentError, "present exactly one code" if device.nil? == code.nil?

          device ? [@devices, digest(device)] : [@codes, digest(code || raise)]
        end

        def hydrate(entry, device, code)
          return unless entry

          client = @clients.get(entry.client_id)
          user = @users.get(entry.user_id) if entry.user_id
          return unless client && (!entry.user_id || user)

          DeviceAuthorization.new(device_code: Secret.new(device || ""), user_code: Secret.new(code || ""),
                                  user: user, client: client, expires_at: entry.expires_at, denied: entry.denied,
                                  scope: entry.scope, interval: entry.interval, last_polled: entry.last_polled)
        end

        def change(device, code, decide: false)
          index, key = lookup(device, code)
          loop do
            old = @lock.synchronize { index[key] }
            raise DeviceDecisionError, "missing authorization" unless old
            raise DeviceDecisionError, "already decided" if decide && (old.denied || old.user_id)

            updated = yield old
            result = hydrate(updated, device, code)
            raise DeviceDecisionError, "missing application record" unless result

            committed = @lock.synchronize do
              next false unless index[key].equal?(old)
              raise DeviceDecisionError, "expired" if decide && @clock.now >= old.expires_at

              @devices[old.device] = @codes[old.code] = updated
              true
            end
            return result if committed
          end
        end
      end
    end
  end
end
