# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Process-local, bounded collection of one-time WebAuthn ceremonies.
      class MemoryPasskeyChallengeStore
        # Choose a capacity covering the expected number of concurrent ceremonies.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore.new
        def initialize(max_entries: 10_000)
          raise ArgumentError unless max_entries.is_a?(Integer) && max_entries.positive?

          @max = max_entries
          @rows = {}
          @mutex = Mutex.new
        end

        # Store a challenge under a random secret handle. Persist only the digest.
        # @example
        #   store = Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore.new
        #   store.put(Udibo::OAuth2::Secret.new("example"), { challenge: "example" })
        def put(handle, challenge)
          key = digest(handle)
          row = challenge.transform_values { |v| v.is_a?(String) ? v.dup.freeze : v }.freeze
          @mutex.synchronize do
            raise ArgumentError if @rows.key?(key)

            @rows.shift if @rows.size >= @max
            @rows[key] = row
          end
          nil
        end

        # Remove and return a challenge exactly once, before checking the response.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyChallengeStore.new.take(Udibo::OAuth2::Secret.new("example"))
        def take(handle)
          key = digest(handle)
          @mutex.synchronize { @rows.delete(key) }
        end

        private

        def digest(handle)
          raise ArgumentError if handle.expose.empty?

          OpenSSL::Digest::SHA256.digest(handle.expose)
        end
      end

      # Thread-safe passkey records indexed by globally unique credential ID.
      class MemoryPasskeyStore
        # Create an empty local store.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyStore.new
        def initialize
          @mutex = Mutex.new
          @records = {}
        end

        # List one user's credentials in creation order, optionally filtered by RP ID.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyStore.new.list("sam")
        def list(user, rp_id: nil)
          @mutex.synchronize do
            @records.values.select { |row| row[:user_id] == user && (!rp_id || row[:rp_id] == rp_id) }
                    .sort_by { |row| row[:created_at_ms] }.freeze
          end
        end

        # Look up a credential by its canonical base64url ID.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyStore.new.find("id")
        def find(identifier)
          @mutex.synchronize { @records[identifier] }
        end

        # Insert a credential under the owner's limit in one transaction.
        # @example
        #   store = Udibo::OAuth2::Identity::MemoryPasskeyStore.new
        #   store.add({ user_id: "sam", credential_id: "key", transports: [] }, limit: 25)
        def add(passkey, limit:)
          # @type var row: Hash[Symbol, untyped]
          row = passkey.transform_values { |v| v.is_a?(String) ? v.dup.freeze : v }
          row[:transports] = row.fetch(:transports).map { |v| v.dup.freeze }.freeze
          identifier = row.fetch(:credential_id)
          user = row.fetch(:user_id)
          @mutex.synchronize do
            next :duplicate if @records.key?(identifier)
            next :limit_reached if @records.values.count { |entry| entry[:user_id] == user } >= limit

            @records[identifier] = row.freeze
            :added
          end
        end

        # Commit a successful use only if the previous counter still matches.
        # @example
        #   store = Udibo::OAuth2::Identity::MemoryPasskeyStore.new
        #   store.record_use("key", previous: 0, sign_count: 1, backed_up: false, used_at_ms: 1000)
        def record_use(identifier, previous:, sign_count:, backed_up:, used_at_ms:, expected_key: nil)
          @mutex.synchronize do
            row = @records[identifier]
            next false unless row && row[:sign_count] == previous
            next false if expected_key && row[:public_key] != expected_key
            next false unless sign_count > previous || (sign_count.zero? && previous.zero?)

            @records[identifier] =
              row.merge(sign_count: sign_count, backed_up: backed_up, last_used_at_ms: used_at_ms).freeze
            true
          end
        end

        # Rename only the given owner's credential.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyStore.new.rename("sam", "key", "Phone")
        def rename(user, identifier, name)
          @mutex.synchronize do
            row = @records[identifier]
            next false unless row && row[:user_id] == user

            @records[identifier] = row.merge(name: name.dup.freeze).freeze
            true
          end
        end

        # Remove only the given owner's credential.
        # @example
        #   Udibo::OAuth2::Identity::MemoryPasskeyStore.new.remove("sam", "key")
        def remove(user, identifier)
          @mutex.synchronize do
            row = @records[identifier]
            next false unless row && row[:user_id] == user

            @records.delete(identifier)
            true
          end
        end
      end
    end
  end
end
