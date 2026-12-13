# frozen_string_literal: true

module Udibo
  module OAuth2
    # Process-local BFF sessions. Records contain a :created_at time, a :tokens
    # hash with wrapped credentials, and optional :user, :sub and :sid fields.
    class MemorySessionStore
      # A short-lived write capability bound to the current refresh block.
      class Lease
        # Supply the guarded write and conditional delete operations.
        # @example
        #   Udibo::OAuth2::MemorySessionStore::Lease.new(->(row) { row }, ->(_) { false })
        def initialize(write, remove)
          @write = write
          @remove = remove
          @owner = Fiber.current
        end

        # Replace the live session. A revoked or expired lease cannot write.
        # @example
        #   store = Udibo::OAuth2::MemorySessionStore.new
        #   row = { created_at: Udibo::OAuth2::Clock.new.now, tokens: {} }
        #   store.with_refresh_lock(store.create(row)) { |lease| lease.update(row) }
        def update(record)
          check
          @write.call(record)
        end

        # Destroy only if the stored refresh token still matches.
        # @example
        #   store = Udibo::OAuth2::MemorySessionStore.new
        #   id = store.create({ created_at: Udibo::OAuth2::Clock.new.now, tokens: {} })
        #   store.with_refresh_lock(id) { |lease| lease.destroy(Udibo::OAuth2::Secret.new("old")) }
        def destroy(token)
          check
          @remove.call(token)
        end

        # Invalidate the lease when its block exits.
        # @example
        #   Udibo::OAuth2::MemorySessionStore::Lease.new(->(_) {}, ->(_) { false }).close
        def close
          @owner = nil
        end

        private

        def check
          raise Error.upstream(code: "invalid_grant") unless Fiber.current.equal?(@owner)
        end
      end

      # Absolute lifetime in seconds, independent of the last refresh.
      # @example
      #   Udibo::OAuth2::MemorySessionStore.new.max_age
      attr_reader :max_age

      # Configure the maximum age and number of live sessions.
      # @example
      #   Udibo::OAuth2::MemorySessionStore.new(max_age: 3600)
      def initialize(clock: Clock.new, max_age: 1_209_600, limit: 10_000)
        raise ArgumentError, "invalid bounds" unless [limit, max_age].all? { |n| n.is_a?(Integer) && n.positive? }

        @max_age = max_age
        @limit = limit
        @clock = clock
        @lock = Mutex.new
        @rows = {}
        @locks = {}
      end

      # Insert a snapshot and return an opaque cookie credential.
      # @example
      #   Udibo::OAuth2::MemorySessionStore.new.create({ created_at: Udibo::OAuth2::Clock.new.now, tokens: {} })
      def create(record)
        id = Secret.new(SecureRandom.urlsafe_base64(32))
        value = snapshot(record)
        @lock.synchronize do
          @rows.shift while @rows.size >= @limit
          @rows[key(id)] = value
        end
        id
      end

      # Read a live session or return nil.
      # @example
      #   Udibo::OAuth2::MemorySessionStore.new.read(Udibo::OAuth2::Secret.new("cookie"))
      def read(id)
        @lock.synchronize { live(key(id)) }
      end

      # Replace the data while keeping the original creation time.
      # @example
      #   store = Udibo::OAuth2::MemorySessionStore.new
      #   row = { created_at: Udibo::OAuth2::Clock.new.now, tokens: {} }
      #   store.update(store.create(row), row)
      def update(id, record)
        digest = key(id)
        value = snapshot(record)
        @lock.synchronize do
          old = live(digest) || raise(Error.upstream(code: "invalid_grant"))
          @rows[digest] = value.merge(created_at: old.fetch(:created_at)).freeze
        end
        id
      end

      # End one browser session.
      # @example
      #   Udibo::OAuth2::MemorySessionStore.new.destroy(Udibo::OAuth2::Secret.new("cookie"))
      def destroy(id)
        @lock.synchronize { @rows.delete(key(id)) }
        nil
      end

      # Apply a verified back-channel logout to the OP session or subject.
      # @example
      #   Udibo::OAuth2::MemorySessionStore.new.logout(sub: "subject", sid: nil)
      def logout(sub:, sid:)
        @lock.synchronize do
          @rows.delete_if { |_, row| sid && row[:sid] ? sid == row[:sid] : sub && sub == row[:sub] }
        end
        nil
      end

      # Serialize refreshes per session. Re-read after acquiring the lease.
      # @example
      #   store = Udibo::OAuth2::MemorySessionStore.new
      #   id = store.create({ created_at: Udibo::OAuth2::Clock.new.now, tokens: {} })
      #   store.with_refresh_lock(id) { |lease| store.read(id) }
      def with_refresh_lock(id)
        digest = key(id)
        entry = @lock.synchronize do
          item = (@locks[digest] ||= [Mutex.new, 0])
          item[1] += 1
          item
        end
        begin
          entry[0].synchronize do
            lease = Lease.new(->(row) { update(id, row) }, ->(token) { remove(digest, token) })
            begin
              yield lease
            ensure
              lease.close
            end
          end
        ensure
          @lock.synchronize do
            entry[1] -= 1
            @locks.delete(digest) if entry[1].zero?
          end
        end
      end

      private

      def key(id)
        OpenSSL::Digest::SHA256.digest(id.expose)
      end

      def snapshot(value)
        case value
        when Hash then value.transform_values { |item| snapshot(item) }.freeze
        when Array then value.map { |item| snapshot(item) }.freeze
        when String, Time then value.dup.freeze
        else value
        end
      end

      def live(digest)
        row = @rows[digest]
        @rows.delete(digest) if row && @clock.now >= row.fetch(:created_at) + @max_age
        @rows[digest]
      end

      def remove(digest, token)
        @lock.synchronize do
          return false unless live(digest)&.dig(:tokens, "refresh_token")&.matches?(token.expose)

          @rows.delete(digest)
          true
        end
      end
    end
  end
end
