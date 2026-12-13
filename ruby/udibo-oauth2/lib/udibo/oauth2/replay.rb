# frozen_string_literal: true

module Udibo
  module OAuth2
    # A shared proof store must implement spend(key, expires_at:) atomically.
    module DpopReplayStore
    end

    # Single-process DPoP replay protection. Multiple processes need a shared store.
    class MemoryDpopReplayStore
      # Optionally bound the number of live keys. A full store refuses new proofs.
      # @example
      #   Udibo::OAuth2::MemoryDpopReplayStore.new(max_entries: 10_000)
      def initialize(clock: Clock.new, max_entries: nil)
        unless max_entries.nil? || (max_entries.is_a?(Integer) && max_entries.positive?)
          raise ArgumentError, "invalid replay capacity"
        end

        @clock = clock
        @capacity = max_entries
        @spent = {}
        @lock = Mutex.new
        @earliest = nil
      end

      # Claim the key until its exclusive deadline. Never evict live keys for space.
      # @example
      #   clock = Udibo::OAuth2::Clock.new
      #   Udibo::OAuth2::MemoryDpopReplayStore.new(clock: clock).spend("jkt:jti", expires_at: clock.now + 60)
      def spend(key, expires_at:)
        digest = OpenSSL::Digest::SHA256.digest(key)
        deadline = expires_at.getutc.freeze
        @lock.synchronize do
          now = @clock.now
          earliest = @earliest
          if earliest && earliest <= now
            @spent.delete_if { |_, expiry| expiry <= now }
            earliest = @spent.values.min
            @earliest = earliest
          end
          limit = @capacity
          return false if @spent.key?(digest) || (limit && @spent.length >= limit)

          @spent[digest] = deadline
          @earliest = deadline if !earliest || deadline < earliest
          true
        end
      end
    end
  end
end
