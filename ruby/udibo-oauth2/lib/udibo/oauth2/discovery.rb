# frozen_string_literal: true

module Udibo
  module OAuth2
    # Discovery caches implement resolve(issuer) { load_metadata } and return
    # a DiscoveryCacheEntry. Concurrent callers can share a load.
    module DiscoveryCache
    end

    # A discovery document and its exclusive freshness deadline.
    class DiscoveryCacheEntry
      # Immutable metadata with literal string keys.
      # @example
      #   Udibo::OAuth2::DiscoveryCacheEntry.new(metadata: {}, expires_at: Time.at(0)).metadata
      attr_reader :metadata

      # UTC cutoff, or nil for a document without a deadline.
      # @example
      #   Udibo::OAuth2::DiscoveryCacheEntry.new(metadata: {}, expires_at: Time.at(0)).expires_at
      attr_reader :expires_at

      # Copy a JSON metadata document into a deeply frozen snapshot.
      # @example
      #   Udibo::OAuth2::DiscoveryCacheEntry.new(metadata: {}, expires_at: Time.at(42))
      def initialize(metadata:, expires_at:)
        raise ArgumentError, "expected a metadata object" unless metadata.is_a?(Hash)

        @metadata = JSON.parse(JSON.generate(metadata), freeze: true)
        @expires_at = expires_at&.getutc&.freeze
        freeze
      end
    end

    # Freshness window for discovered metadata, in milliseconds.
    DEFAULT_DISCOVERY_TTL_MS = 3_600_000

    # Maximum number of issuer documents kept in the default process cache.
    DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES = 100

    # Bounded per-process discovery cache. Never holds the lock over a load.
    class MemoryDiscoveryCache
      Flight = Struct.new(:ready, :entry, :failure, :done)
      private_constant :Flight

      # Choose a cache size, an injected clock and a lifetime in milliseconds.
      # @example
      #   Udibo::OAuth2::MemoryDiscoveryCache.new(max_entries: 100)
      def initialize(clock: Clock.new, ttl_ms: DEFAULT_DISCOVERY_TTL_MS, max_entries: DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES)
        raise ArgumentError, "invalid cache size" unless max_entries.is_a?(Integer) && max_entries.positive?
        unless ttl_ms == Float::INFINITY || (ttl_ms.is_a?(Integer) && ttl_ms >= 0)
          raise ArgumentError, "invalid discovery lifetime"
        end

        @clock = clock
        @ttl_ms = ttl_ms
        @max_entries = max_entries
        @entries = {}
        @pending = {}
        @lock = Mutex.new
      end

      # Return fresh metadata or join the first caller loading this issuer.
      # A cancelled waiter leaves the shared load alone.
      # @example
      #   cache = Udibo::OAuth2::MemoryDiscoveryCache.new
      #   cache.resolve("https://example.org") { { "issuer" => "https://example.org" } }
      def resolve(issuer)
        key = issuer.sub(%r{/+\z}, "")
        owned = nil
        @lock.synchronize do
          cached = @entries.delete(key)
          return @entries[key] = cached if cached && fresh?(cached, @clock.now)

          flight = @pending[key]
          return wait_for(flight) if flight

          owned = Flight.new(ConditionVariable.new)
          @pending[key] = owned
        end
        metadata = yield
        expires_at = @clock.now + Rational(@ttl_ms, 1000) if @ttl_ms.finite?
        result = DiscoveryCacheEntry.new(metadata: metadata, expires_at: expires_at)
        @lock.synchronize do
          now = @clock.now
          @entries.delete_if { |_, item| !fresh?(item, now) }
          @entries.shift while @entries.size >= @max_entries
          @entries[key] = result
        end
        result
      rescue StandardError => e
        failure = e
        raise
      ensure
        if owned
          @lock.synchronize do
            owned.entry = result
            owned.failure = failure
            owned.done = true
            @pending.delete(key)
            owned.ready.broadcast
          end
        end
      end

      # Invalidate one cached document. An in-flight load can refill it.
      # @example
      #   Udibo::OAuth2::MemoryDiscoveryCache.new.delete("https://example.org")
      def delete(issuer)
        @lock.synchronize { @entries.delete(issuer.sub(%r{/+\z}, "")) }
      end

      # Drop all completed entries.
      # @example
      #   Udibo::OAuth2::MemoryDiscoveryCache.new.clear
      def clear
        @lock.synchronize { @entries.clear }
        nil
      end

      private

      def fresh?(entry, now)
        deadline = entry.expires_at
        deadline.nil? || now < deadline
      end

      def wait_for(flight)
        flight.ready.wait(@lock) until flight.done
        raise flight.failure if flight.failure

        flight.entry || raise("discovery load cancelled")
      end
    end
  end
end
