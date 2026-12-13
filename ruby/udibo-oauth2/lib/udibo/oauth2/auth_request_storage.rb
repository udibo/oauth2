# frozen_string_literal: true

module Udibo
  module OAuth2
    # Bounded, single-process storage for one client's pending sign-ins.
    # Keys are SHA-256 digests. Records keep credentials wrapped and distinguish
    # an absent :max_age from an explicit nil.
    class MemoryAuthRequestStorage
      # Set the maximum number of outstanding states for this client.
      # @example
      #   Udibo::OAuth2::MemoryAuthRequestStorage.new(limit: 20)
      def initialize(limit: 100)
        raise ArgumentError, "invalid state limit" unless limit.is_a?(Integer) && limit.positive?

        @limit = limit
        @lock = Mutex.new
        @records = {}
      end

      # Save a snapshot and evict the oldest pending request at capacity.
      # @example
      #   store = Udibo::OAuth2::MemoryAuthRequestStorage.new
      #   store.set(Udibo::OAuth2::Secret.new("state"), {created_at: Udibo::OAuth2::Clock.new.now,
      #              code_verifier: Udibo::OAuth2::Secret.new("verifier"), max_age: nil})
      def set(state, record)
        key = digest(state)
        snapshot = record.transform_values { |v| v.is_a?(String) || v.is_a?(Time) ? v.dup.freeze : v }.freeze
        @lock.synchronize do
          @records.delete(key)
          @records.shift while @records.size >= @limit
          @records[key] = snapshot
        end
        nil
      end

      # Look up a pending request without consuming it.
      # @example
      #   Udibo::OAuth2::MemoryAuthRequestStorage.new.get(Udibo::OAuth2::Secret.new("state"))
      def get(state)
        @lock.synchronize { @records[digest(state)] }
      end

      # Redeem a state exactly once, even across concurrent callbacks.
      # @example
      #   Udibo::OAuth2::MemoryAuthRequestStorage.new.take(Udibo::OAuth2::Secret.new("state"))
      def take(state)
        @lock.synchronize { @records.delete(digest(state)) }
      end

      # Discard the request for one state.
      # @example
      #   Udibo::OAuth2::MemoryAuthRequestStorage.new.delete(Udibo::OAuth2::Secret.new("state"))
      def delete(state)
        take(state)
        nil
      end

      # Clear all requests or only requests started before a cutoff.
      # @example
      #   Udibo::OAuth2::MemoryAuthRequestStorage.new.clear
      def clear(before: nil)
        @lock.synchronize { @records.delete_if { |_, row| !before || row.fetch(:created_at) < before } }
        nil
      end

      private

      def digest(state)
        raise ArgumentError, "empty state" if state.expose.empty?

        OpenSSL::Digest::SHA256.digest(state.expose)
      end
    end
  end
end
