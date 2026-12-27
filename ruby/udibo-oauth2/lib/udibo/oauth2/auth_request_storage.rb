# frozen_string_literal: true

module Udibo
  module OAuth2
    # Persistence boundary for short-lived authorization state.
    module AuthRequestRecord
      # Fixed field names prevent arbitrary JSON names from becoming symbols.
      FIELDS = %i[created_at code_verifier replaces_session scope return_to nonce scope_forwarded max_age].freeze
      private_constant :FIELDS

      # Encode an application record for encrypted storage, exposing the verifier and replaced session.
      # @example
      #   Udibo::OAuth2::AuthRequestRecord.stored({created_at: Time.at(0),
      #     code_verifier: Udibo::OAuth2::Secret.new("example"), max_age: nil}).keys
      def self.stored(record)
        raise ArgumentError, "invalid authorization fields" unless (record.keys - FIELDS).empty?

        result = record.transform_keys(&:to_s)
        result["created_at"] = record.fetch(:created_at).getutc.iso8601(9)
        result["code_verifier"] = record.fetch(:code_verifier).expose
        result["replaces_session"] = record.fetch(:replaces_session).expose if record.key?(:replaces_session)
        restore(result)
        result.freeze
      end

      # Restore a trusted record, preserving an absent max_age and an explicit null separately.
      # @example
      #   Udibo::OAuth2::AuthRequestRecord.restore({"created_at" => "2026-01-01T00:00:00Z",
      #     "code_verifier" => "example"}).key?(:max_age)
      def self.restore(data)
        raise ArgumentError unless data.is_a?(Hash) && (data.keys - FIELDS.map(&:to_s)).empty?

        time = data.fetch("created_at")
        raise ArgumentError unless time.is_a?(String) && time.end_with?("Z")

        # @type var record: Hash[Symbol, untyped]
        record = { created_at: Time.iso8601(time).freeze, code_verifier: credential(data.fetch("code_verifier")) }
        record[:replaces_session] = credential(data["replaces_session"]) if data.key?("replaces_session")
        %i[scope nonce return_to].each do |key|
          next unless data.key?(key.to_s)

          value = data[key.to_s]
          raise ArgumentError unless value.nil? || value.is_a?(String)

          record[key] = value&.dup&.freeze
        end
        if data.key?("scope_forwarded")
          raise ArgumentError unless [true, false].include?(data["scope_forwarded"])

          record[:scope_forwarded] = data["scope_forwarded"]
        end
        if data.key?("max_age")
          age = data["max_age"]
          raise Error.upstream(code: "login_required") unless age.nil? || (age.is_a?(Integer) && age >= 0)

          record[:max_age] = age
        end
        record.freeze
      rescue ArgumentError, KeyError, TypeError
        raise ArgumentError, "invalid authorization record", cause: nil
      end

      def self.credential(value)
        raise ArgumentError unless value.is_a?(String) && !value.empty?

        Secret.new(value)
      end
      private_class_method :credential
    end

    # Bounded, single-process storage for one client's pending sign-ins.
    # Keys are SHA-256 digests. Records keep credentials wrapped and distinguish
    # an absent :max_age from an explicit nil.
    class MemoryAuthRequestStorage
      # Set the maximum number of outstanding states for this client. Defaults to 1,000.
      # @example
      #   Udibo::OAuth2::MemoryAuthRequestStorage.new(limit: 20)
      def initialize(limit: 1_000, clock: Clock.new)
        raise ArgumentError, "invalid state limit" unless limit.is_a?(Integer) && limit.positive?

        @clock = clock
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
          if @records.size >= @limit && snapshot[:created_at].is_a?(Time) && snapshot[:created_at] <= @clock.now - 600
            return nil
          end

          @records.delete(key)
          if @records.size >= @limit
            cutoff = @clock.now - 600
            @records.delete_if { |_, row| row[:created_at].is_a?(Time) && row[:created_at] <= cutoff }
          end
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
