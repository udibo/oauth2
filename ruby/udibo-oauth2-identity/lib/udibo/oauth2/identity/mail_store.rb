# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Process-local one-time mail links, indexed by digest. Keep consumed
      # records so a repeated presentation cannot become a fresh claim.
      class MemoryTokenFlowStore
        # Start with an empty set of links.
        # @example
        #   Udibo::OAuth2::Identity::MemoryTokenFlowStore.new
        def initialize
          @mutex = Mutex.new
          @records = {}
        end

        # Insert a single digest without replacing sibling links.
        # @example
        #   Udibo::OAuth2::Identity::MemoryTokenFlowStore.new.save({ digest: "hash", subject: "sam", purpose: "reset" })
        def save(record)
          @mutex.synchronize { @records[record.fetch(:digest)] = snapshot(record) }
          nil
        end

        # Replace the outstanding link for this subject and purpose in one operation.
        # @example
        #   store = Udibo::OAuth2::Identity::MemoryTokenFlowStore.new
        #   store.replace_pending({ digest: "hash", subject: "sam", purpose: "reset" })
        def replace_pending(record)
          row = snapshot(record)
          digest = row.fetch(:digest)
          @mutex.synchronize do
            drop(row.fetch(:subject), row.fetch(:purpose))
            @records[digest] = row
          end
          nil
        end

        # Read the immutable record for a digest.
        # @example
        #   Udibo::OAuth2::Identity::MemoryTokenFlowStore.new.get("hash")
        def get(digest)
          @mutex.synchronize { @records[digest] }
        end

        # Claim an unexpired link exactly once.
        # @example
        #   Udibo::OAuth2::Identity::MemoryTokenFlowStore.new.mark_consumed("hash", now_ms: 0)
        def mark_consumed(digest, now_ms:)
          @mutex.synchronize do
            row = @records[digest]
            next false unless row && !row[:consumed_at_ms] && row.fetch(:expires_at_ms) > now_ms

            @records[digest] = row.merge(consumed_at_ms: now_ms).freeze
            true
          end
        end

        # Revoke outstanding links for one account and purpose.
        # @example
        #   Udibo::OAuth2::Identity::MemoryTokenFlowStore.new.delete_by_subject("sam", "signin_link")
        def delete_by_subject(subject, purpose)
          @mutex.synchronize { drop(subject, purpose) }
          nil
        end

        private

        def snapshot(record)
          record.transform_values { |value| value.is_a?(String) ? value.dup.freeze : value }.freeze
        end

        def drop(subject, purpose)
          @records.delete_if do |_, row|
            row[:subject] == subject && row[:purpose] == purpose && !row[:consumed_at_ms]
          end
        end
      end

      # Atomic per-address passcode reservations. A replaced code cannot
      # spend, invalidate or add guesses to its successor.
      class MemoryOtpStore
        # Create a process-local passcode store.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new
        def initialize
          @mutex = Mutex.new
          @records = {}
          @keys = {}
        end

        # Replace the current passcode with a fresh digest and guess budget.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new.create({ id: "1", email: "sam@example.org", purpose: "signin" })
        def create(record)
          row = record.transform_values { |value| value.is_a?(String) ? value.dup.freeze : value }.freeze
          key = [row.fetch(:email), row.fetch(:purpose)].freeze
          identifier = row.fetch(:id)
          @mutex.synchronize do
            @records.delete(@keys[key])
            @keys[key] = identifier
            @records[identifier] = row
          end
          nil
        end

        # Find the current record, including an expired one until replacement.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new.find_active("sam@example.org", "signin")
        def find_active(email, purpose)
          @mutex.synchronize do
            key = @keys[[email, purpose]]
            key && @records[key]
          end
        end

        # Count a guess before comparing the supplied code.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new.record_attempt("1")
        def record_attempt(identifier)
          @mutex.synchronize do
            row = @records[identifier]
            next 0 unless row

            count = row.fetch(:attempts, 0) + 1
            @records[identifier] = row.merge(attempts: count).freeze
            count
          end
        end

        # Spend exactly this record before its deadline.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new.consume("1", now_ms: 0)
        def consume(identifier, now_ms:)
          @mutex.synchronize do
            row = @records[identifier]
            next false unless row && now_ms < row.fetch(:expires_at_ms)

            remove?(identifier)
          end
        end

        # Roll back a failed delivery without touching a replacement.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new.invalidate_by_id("1")
        def invalidate_by_id(identifier)
          @mutex.synchronize { remove?(identifier) }
        end

        # Retire an address's current code, optionally matching a specific issuance.
        # @example
        #   Udibo::OAuth2::Identity::MemoryOtpStore.new.invalidate("sam@example.org", "signin")
        def invalidate(email, purpose, expected: nil)
          @mutex.synchronize do
            current = @keys[[email, purpose]]
            next false unless current && (!expected || expected == current)

            remove?(current)
          end
        end

        private

        def remove?(identifier)
          row = @records.delete(identifier)
          return false unless row

          @keys.delete([row[:email], row[:purpose]])
          true
        end
      end
    end
  end
end
