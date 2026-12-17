# frozen_string_literal: true

module Udibo
  module OAuth2
    # An issuer's signing keys, reused for an hour and fetched again early at
    # most once every 30 seconds for a key id the cached set lacks.
    class IdTokenKeys
      TTL_SECONDS = 3600
      REFETCH_INTERVAL_SECONDS = 30
      MAX_ENTRIES = 32

      def initialize(clock)
        @clock = clock
        @lock = Mutex.new
        @entries = {}
      end

      def fetch(uri, refetch: false)
        now = @clock.now
        entry = @lock.synchronize { @entries[uri] }
        if entry
          fetched = entry[:fetched]
          keys = fetched && now - fetched < TTL_SECONDS ? entry[:keys] : nil
          return keys if keys && !refetch

          if now - entry.fetch(:attempt) < REFETCH_INTERVAL_SECONDS
            return keys if keys

            raise TransportError, "invalid key set"
          end
        end
        store(uri, { fetched: entry&.fetch(:fetched), attempt: now, keys: entry&.fetch(:keys) })
        keys = yield.freeze
        store(uri, { fetched: now, attempt: now, keys: keys })
        keys
      end

      private

      def store(uri, entry)
        @lock.synchronize do
          @entries.delete(uri)
          @entries.shift while @entries.size >= MAX_ENTRIES
          @entries[uri] = entry
        end
      end
    end
    private_constant :IdTokenKeys
  end
end
