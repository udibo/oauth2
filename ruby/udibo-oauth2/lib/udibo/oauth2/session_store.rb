# frozen_string_literal: true

module Udibo
  module OAuth2
    # Fourteen days in milliseconds, as used by the shared cookie format.
    DEFAULT_SESSION_MAX_AGE_MS = 14 * 86_400 * 1000

    # Conversion between Ruby session rows and the shared encrypted cookie payload.
    module SessionRecord
      # Produce plaintext for encrypted storage only. Never log the returned data.
      # @example
      #   tokens = { "access_token" => Udibo::OAuth2::Secret.new("example"), "token_type" => "Bearer" }
      #   Udibo::OAuth2::SessionRecord.stored({tokens: tokens, created_at: Time.at(0)}).keys
      def self.stored(row)
        tokens = row.fetch(:tokens)
        created = row.fetch(:created_at)
        expiry = row[:expires_at]
        user = row[:user]
        sid = row[:sid]
        user = user.merge("sid" => sid.expose) if sid && user.is_a?(Hash) && user["sid"].equal?(sid)
        data = { "tokens" => { "accessToken" => tokens.fetch("access_token").expose,
                               "tokenType" => tokens.fetch("token_type"), "scope" => tokens["scope"],
                               "accessTokenExpiresAt" => expiry && (expiry.to_r * 1000).floor,
                               "idToken" => tokens["id_token"]&.expose }.compact,
                 "refreshToken" => tokens["refresh_token"]&.expose,
                 "user" => user, "sid" => row[:sid]&.expose, "sub" => row[:sub], "iss" => row[:iss],
                 "createdAt" => (created.to_r * 1000).floor,
                 "updatedAt" => (row.fetch(:updated_at, created).to_r * 1000).floor }.compact
        restore(data)
        data.freeze
      end

      # Read a stored session, rewrapping credentials and ignoring unknown JSON members.
      # @example
      #   Udibo::OAuth2::SessionRecord.restore({"createdAt" => 0, "updatedAt" => 0,
      #     "tokens" => {"accessToken" => "example", "tokenType" => "Bearer"}})
      def self.restore(data)
        raise ArgumentError unless data.is_a?(Hash) && (values = data["tokens"]).is_a?(Hash)
        raise ArgumentError unless values["tokenType"].is_a?(String) && !values["tokenType"].empty?
        raise ArgumentError unless [values["scope"], data["sid"], data["sub"], data["iss"]].compact.all?(String)
        raise ArgumentError unless data["user"].nil? || data["user"].is_a?(Hash)

        tokens = { "access_token" => credential(values["accessToken"]), "token_type" => values["tokenType"],
                   "scope" => values["scope"] }.compact
        tokens["id_token"] = credential(values["idToken"]) if values.key?("idToken")
        tokens["refresh_token"] = credential(data["refreshToken"]) if data.key?("refreshToken")
        snapshot({ tokens: tokens, created_at: time(data["createdAt"]), updated_at: time(data["updatedAt"]),
                   expires_at: values.key?("accessTokenExpiresAt") ? time(values["accessTokenExpiresAt"]) : nil,
                   user: data["user"], sid: data["sid"] && credential(data["sid"]),
                   sub: data["sub"], iss: data["iss"] }.compact)
      rescue ArgumentError
        raise ArgumentError, "invalid session record", cause: nil
      end

      # Match an OP session first, falling back to the OP subject for older sessions.
      # @example
      #   Udibo::OAuth2::SessionRecord.matches_logout?({sub: "op-user"}, sub: "op-user")
      def self.matches_logout?(row, sub: nil, sid: nil)
        return false if sid && (sid.empty? || Secret.placeholder?(sid))
        return row[:sid].matches?(sid) if sid && row[:sid]

        !sub.nil? && sub == (row[:sub] || row.dig(:user, "sub"))
      end

      # Isolate the store from mutations of nested application claims.
      # @example
      #   Udibo::OAuth2::SessionRecord.snapshot({user: {"roles" => ["editor"]}})
      def self.snapshot(row)
        value = row.transform_values { |item| copy(item) }
        sid = value[:sid]
        if sid
          raise ArgumentError, "expected wrapped session identifier" unless sid.is_a?(Secret) && !sid.expose.empty?

          user = value[:user]
          if user.is_a?(Hash) && user["sid"].is_a?(String) && sid.matches?(user["sid"])
            value[:user] = user.merge("sid" => sid).freeze
          end
        end
        value.freeze
      end

      def self.copy(value)
        case value
        when Hash then value.transform_values { |item| copy(item) }.freeze
        when Array then value.map { |item| copy(item) }.freeze
        when String, Time then value.dup.freeze
        else value
        end
      end

      def self.time(value)
        raise ArgumentError unless value.is_a?(Integer) && value.abs <= 9_007_199_254_740_991

        Time.at(Rational(value, 1000)).utc
      end

      def self.credential(value)
        raise ArgumentError unless value.is_a?(String) && !value.empty?

        Secret.new(value)
      end
      private_class_method :time, :credential, :copy
    end

    # Process-local BFF sessions. Records contain a :created_at time, a :tokens
    # hash with wrapped credentials, optional :user and :sub, and a Secret for :sid when present.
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
      def initialize(clock: Clock.new, max_age: DEFAULT_SESSION_MAX_AGE_MS / 1000, limit: 10_000)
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
        value = SessionRecord.snapshot(record)
        @lock.synchronize do
          if @rows.size >= @limit
            cutoff = @clock.now - @max_age
            return id if value.fetch(:created_at) <= cutoff

            @rows.delete_if { |_, row| row.fetch(:created_at) <= cutoff }
          end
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
        value = SessionRecord.snapshot(record)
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
          @rows.delete_if { |_, row| SessionRecord.matches_logout?(row, sid: sid, sub: sub) }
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
