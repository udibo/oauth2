# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Thread-safe fixed windows. Expired counters are collected periodically
      # and the coldest windows are dropped in batches under load.
      class MemoryRateLimitStore
        # Start with an empty set of windows.
        # @example
        #   Udibo::OAuth2::Identity::MemoryRateLimitStore.new
        def initialize
          @mutex = Mutex.new
          @windows = {}
          @writes = 0
        end

        # Count a hit and return its count and fixed deadline in epoch milliseconds.
        # @example
        #   Udibo::OAuth2::Identity::MemoryRateLimitStore.new.increment("address", window_ms: 1000, now_ms: 0)
        def increment(key, window_ms:, now_ms:)
          raise ArgumentError unless window_ms.positive?

          @mutex.synchronize do
            previous = @windows[key]
            previous = nil if previous && previous[:reset_at_ms] <= now_ms
            result = { count: previous ? previous[:count] + 1 : 1,
                       reset_at_ms: previous ? previous[:reset_at_ms] : now_ms + window_ms }.freeze
            @windows[key] = result
            @writes += 1
            if @writes >= 1000 || @windows.size > 10_000
              @writes = 0
              @windows.delete_if { |_, hit| hit[:reset_at_ms] <= now_ms }
              if @windows.size > 10_000
                @windows.min_by(@windows.size - 9000) { |_, hit| hit.values_at(:count, :reset_at_ms) }
                        .each { |pair| @windows.delete(pair.first) }
              end
            end
            result
          end
        end

        # Drop a key and its deadline.
        # @example
        #   Udibo::OAuth2::Identity::MemoryRateLimitStore.new.reset("address")
        def reset(key)
          @mutex.synchronize { @windows.delete(key) }
          nil
        end

        # Number of windows retained before the next sweep.
        # @example
        #   Udibo::OAuth2::Identity::MemoryRateLimitStore.new.size
        def size
          @mutex.synchronize { @windows.size }
        end
      end

      # Count attempts against a per-key fixed window.
      class RateLimiter
        # Share a store across workers when the limit spans processes.
        # @example
        #   Udibo::OAuth2::Identity::RateLimiter.new(limit: 5)
        def initialize(store: MemoryRateLimitStore.new, limit: 10, window_ms: 900_000, clock: Udibo::OAuth2::Clock.new)
          raise ArgumentError unless [limit, window_ms].all? { |n| n.is_a?(Integer) && n.positive? }

          @store = store
          @limit = limit
          @window_ms = window_ms
          @clock = clock
        end

        # Count the attempt and return permission, remaining hits and retry delay.
        # @example
        #   Udibo::OAuth2::Identity::RateLimiter.new.check("login")[:allowed]
        def check(key)
          now = (@clock.now.to_r * 1000).floor
          window = @store.increment(key, window_ms: @window_ms, now_ms: now)
          left = @limit - window.fetch(:count)
          deadline = window.fetch(:reset_at_ms)
          { allowed: left >= 0, remaining: [0, left].max, reset_at_ms: deadline,
            retry_after_ms: left.negative? ? deadline - now : 0 }.freeze
        end

        # Clear a key after a trusted recovery.
        # @example
        #   Udibo::OAuth2::Identity::RateLimiter.new.reset("login")
        def reset(key)
          @store.reset(key)
        end
      end

      # Atomic process-local lockout records. Idle expiry never clears an active lock.
      class MemoryLockoutStore
        # Pass nil to disable either retention limit.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new(max_entries: 100)
        def initialize(ttl_ms: 86_400_000, max_entries: 10_000, clock: Udibo::OAuth2::Clock.new)
          raise ArgumentError unless [ttl_ms, max_entries].compact.all? { |n| n.is_a?(Integer) && n.positive? }

          @ttl = ttl_ms
          @cap = max_entries
          @clock = clock
          @entries = {}
          @writes = 0
          @mutex = Mutex.new
        end

        # Read a frozen snapshot without extending its idle time.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.get("user", now_ms: 0)
        def get(user, now_ms:)
          @mutex.synchronize { live(user, now_ms)&.first }
        end

        # Atomically reserve one attempt, starting fresh after an elapsed lock.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.increment("user", now_ms: 0)
        def increment(user, now_ms:)
          @mutex.synchronize do
            prior = live(user, now_ms)&.first
            deadline = prior && prior[:locked_until_ms]
            count = prior && (!deadline || deadline > now_ms) ? prior[:failures] : 0
            write(user, count + 1, deadline && deadline > now_ms ? deadline : nil, now_ms)
          end
        end

        # Replace the record without refreshing an existing idle deadline.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.set("user", failures: 1)
        def set(user, failures:, locked_until_ms: nil)
          @mutex.synchronize do
            write(user, failures, locked_until_ms, @entries[user]&.last || (@clock.now.to_r * 1000).floor)
          end
        end

        # Install a lock only if the counted attempts still exist. Preserve any live deadline.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.lock("user", failures: 1, locked_until_ms: 50, now_ms: 0)
        def lock(user, failures:, locked_until_ms:, now_ms:)
          @mutex.synchronize do
            entry = live(user, now_ms)
            next unless entry && entry.first[:failures] >= failures

            deadline = entry.first[:locked_until_ms]
            next deadline if deadline && deadline > now_ms

            entry[0] = entry.first.merge(locked_until_ms: locked_until_ms).freeze
            locked_until_ms
          end
        end

        # Roll back one reservation, retaining a lock if the other failures suffice.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.release("user", max_attempts: 3, now_ms: 0)
        def release(user, max_attempts:, now_ms:)
          @mutex.synchronize do
            entry = live(user, now_ms)
            next unless entry

            deadline = entry.first[:locked_until_ms]
            next if deadline && deadline <= now_ms

            remaining = entry.first[:failures] - 1
            if remaining.positive?
              entry[0] = { failures: remaining, locked_until_ms: remaining >= max_attempts ? deadline : nil }.freeze
            else
              @entries.delete(user)
            end
          end
          nil
        end

        # Drop the account's record.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.clear("user")
        def clear(user)
          @mutex.synchronize { @entries.delete(user) }
          nil
        end

        # Number of records held before the next sweep.
        # @example
        #   Udibo::OAuth2::Identity::MemoryLockoutStore.new.size
        def size
          @mutex.synchronize { @entries.size }
        end

        private

        def live(user, now)
          entry = @entries[user]
          return entry unless entry && expired?(entry, now)

          @entries.delete(user)
          nil
        end

        def expired?(entry, now)
          deadline = entry.first[:locked_until_ms]
          ttl = @ttl
          ttl && now - entry.last >= ttl && (!deadline || deadline <= now)
        end

        def write(user, count, deadline, now)
          record = { failures: count, locked_until_ms: deadline }.freeze
          @entries[user] = [record, now]
          @writes += 1
          limit = @cap
          if @writes >= 1000 || (limit && @entries.size > limit)
            @writes = 0
            @entries.delete_if { |_, item| expired?(item, now) }
            if limit && @entries.size > limit
              victim = @entries.min_by do |key, (row, touched)|
                ending = row[:locked_until_ms]
                [key == user ? 1 : 0, ending && ending > now ? ending : now, row[:failures], touched]
              end
              @entries.delete(victim.first) if victim
            end
          end
          record
        end
      end

      # Reserve before checking a password to count overlapping attempts.
      class Lockout
        # Set the account threshold and duration.
        # @example
        #   Udibo::OAuth2::Identity::Lockout.new(max_attempts: 5)
        def initialize(store: nil, max_attempts: 10, lock_duration_ms: 900_000, clock: Udibo::OAuth2::Clock.new)
          raise ArgumentError unless [max_attempts, lock_duration_ms].all? { |n| n.is_a?(Integer) && n.positive? }

          @store = store || MemoryLockoutStore.new(clock: clock)
          @max = max_attempts
          @duration = lock_duration_ms
          @clock = clock
        end

        # Read failures and the active deadline, if any.
        # @example
        #   Udibo::OAuth2::Identity::Lockout.new.status("user")
        def status(user)
          now = now_ms
          row = @store.get(user, now_ms: now)
          deadline = row && row[:locked_until_ms]
          snapshot(row ? row[:failures] : 0, deadline && deadline > now ? deadline : nil)
        end

        # Reserve once. If a reset races the conditional lock, recount only once.
        # @example
        #   Udibo::OAuth2::Identity::Lockout.new.reserve_attempt("user")
        def reserve_attempt(user)
          now = now_ms
          2.times do |attempt|
            row = @store.increment(user, now_ms: now)
            count = row.fetch(:failures)
            deadline = row[:locked_until_ms]
            fresh = false
            if !deadline && count >= @max
              deadline = @store.lock(user, failures: count, locked_until_ms: now + @duration, now_ms: now)
              next if !deadline && attempt.zero?

              fresh = !deadline.nil? && count == @max
            end
            return snapshot(count, deadline).merge(just_locked: fresh).freeze
          end
          raise "unreachable"
        end

        # Undo one attempt when password verification could not run.
        # @example
        #   Udibo::OAuth2::Identity::Lockout.new.release_attempt("user")
        def release_attempt(user)
          @store.release(user, max_attempts: @max, now_ms: now_ms)
          nil
        end

        # Forget all failures after a successful sign-in or recovery.
        # @example
        #   Udibo::OAuth2::Identity::Lockout.new.reset("user")
        def reset(user)
          @store.clear(user)
        end

        private

        def now_ms
          (@clock.now.to_r * 1000).floor
        end

        def snapshot(count, deadline)
          { failures: count, locked: !deadline.nil?, locked_until_ms: deadline }.freeze
        end
      end
    end
  end
end
