# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Process-local MFA store with conditional activation and single-use factors.
      class MemoryMfaStore
        # Start with no enrollments.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new
        def initialize
          @mutex = Mutex.new
          @records = {}
          @recovery = {}
        end

        # Read an immutable factor snapshot.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.get("sam")
        def get(user)
          @mutex.synchronize { @records[user] }
        end

        # Replace a pending secret while retaining any active credential.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.stage("sam", Udibo::OAuth2::Identity::Totp.generate)
        def stage(user, secret, require_inactive: false)
          @mutex.synchronize do
            row = @records[user] || {} # : result
            next false if require_inactive && row[:secret]

            @records[user] = row.merge(pending: secret).freeze
            true
          end
        end

        # Atomically activate the exact pending secret and replace recovery hashes.
        # @example
        #   store = Udibo::OAuth2::Identity::MemoryMfaStore.new
        #   secret = Udibo::OAuth2::Identity::Totp.generate
        #   store.stage("sam", secret)
        #   store.confirm("sam", secret, 1, [])
        def confirm(user, secret, step, digests)
          replacement = digests.dup.freeze
          @mutex.synchronize do
            next false unless @records.dig(user, :pending)&.matches?(secret.expose)

            @records[user] = { secret: secret, step: step }.freeze
            @recovery[user] = replacement
            true
          end
        end

        # Claim a strictly newer step for this credential once.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.advance("sam", Udibo::OAuth2::Identity::Totp.generate, 2)
        def advance(user, secret, step)
          @mutex.synchronize do
            row = @records[user]
            next false unless row && row[:secret]&.matches?(secret.expose) && row[:step] < step

            @records[user] = row.merge(step: step).freeze
            true
          end
        end

        # Read a snapshot of an account's stored recovery digests.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.recovery_hashes("sam")
        def recovery_hashes(user)
          # @type var empty: Array[Udibo::OAuth2::Secret]
          empty = []
          @mutex.synchronize { @recovery.fetch(user, empty.freeze) }
        end

        # Replace all recovery hashes, optionally checking the active factor.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.rotate_recovery("sam", [])
        def rotate_recovery(user, digests, expected: nil)
          @mutex.synchronize do
            next false if expected && !@records.dig(user, :secret)&.matches?(expected.expose)

            @recovery[user] = digests.dup.freeze
            true
          end
        end

        # Burn a matching digest and return the remaining count, or nil on refusal.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.spend_recovery("sam", Udibo::OAuth2::Secret.new("digest"))
        def spend_recovery(user, digest)
          @mutex.synchronize do
            codes = @recovery.fetch(user, [])
            left = codes.reject { |stored| stored.matches?(digest.expose) }
            next if left.size == codes.size

            @recovery[user] = left.freeze
            left.size
          end
        end

        # Remove pending, active and recovery credentials together.
        # @example
        #   Udibo::OAuth2::Identity::MemoryMfaStore.new.disable("sam")
        def disable(user)
          @mutex.synchronize do
            @recovery.delete(user)
            @records.delete(user)
          end
          nil
        end
      end

      # TOTP and recovery codes with one persistent attempt limit per account.
      class MfaService
        include Protection

        # Reuse one service across requests. Share the store and limiter across workers.
        # @example
        #   Udibo::OAuth2::Identity::MfaService.new
        def initialize(store: MemoryMfaStore.new, totp: Totp.new, recovery_code_count: 10, rate_limiter: nil,
                       clock: Clock.new, events: nil, log_only: false)
          raise ArgumentError unless recovery_code_count.is_a?(Integer) && recovery_code_count.positive?
          raise ArgumentError unless [true, false].include?(log_only)

          @store = store
          @totp = totp
          @clock = clock
          @count = recovery_code_count
          @events = events
          @log_only = log_only
          @limiter = rate_limiter || RateLimiter.new(clock: clock)
        end

        # Issue an enrollment secret and provisioning URI to a reauthenticated user.
        # @example
        #   mfa = Udibo::OAuth2::Identity::MfaService.new
        #   mfa.start_enrollment("sam", issuer: "Example", account_name: "sam@example.org")
        def start_enrollment(user, issuer:, account_name:)
          secret = Totp.generate
          uri = @totp.provision(secret, issuer: issuer, account_name: account_name)
          raise Error, "mfa_already_enrolled" unless @store.stage(user, secret, require_inactive: true) == true

          { secret: secret, provisioning_uri: uri }.freeze
        end

        # Consume the confirmation step and return one-time recovery codes on success.
        # @example
        #   mfa = Udibo::OAuth2::Identity::MfaService.new
        #   mfa.confirm_enrollment("sam", Udibo::OAuth2::Secret.new("000000"))
        def confirm_enrollment(user, code)
          check_limit(user)
          record = @store.get(user)
          raise Error, "mfa_already_enrolled" if record && record[:secret]

          pending = record && record[:pending]
          step = pending && @totp.verify(pending, code, at: @clock.now)
          return unless step

          codes = RecoveryCodes.generate(count: @count)
          return unless @store.confirm(user, pending, step, hashes(codes)) == true

          clear_limit(user)
          emit("mfa.enrollment.confirmed", user_id: user)
          codes
        end

        # Check a factor once, optionally restricting the accepted method.
        # @example
        #   mfa = Udibo::OAuth2::Identity::MfaService.new
        #   mfa.verify("sam", Udibo::OAuth2::Secret.new("000000"), method: :totp)[:valid]
        def verify(user, code, method: nil)
          raise ArgumentError unless [nil, :totp, :recovery].include?(method)

          check_limit(user)
          record = @store.get(user)
          secret = record && record[:secret]
          return failed(user, "invalid") unless secret

          if method != :recovery
            step = @totp.verify(secret, code, at: @clock.now)
            if step
              return failed(user, "replayed") unless @store.advance(user, secret, step) == true

              return verified(user, "totp", nil)
            end
          end
          if method != :totp && RecoveryCodes.normalize(code).expose.size == 16
            left = @store.spend_recovery(user, RecoveryCodes.digest(code))
            return verified(user, "recovery", left) if left.is_a?(Integer) && left >= 0
          end
          failed(user, "invalid")
        end

        # Report whether an enrollment is active, pending or absent.
        # @example
        #   Udibo::OAuth2::Identity::MfaService.new.enrollment_status("sam")
        def enrollment_status(user)
          row = @store.get(user)
          return :none unless row

          row[:secret] ? :active : :pending
        end

        # Replace all backup codes after fresh authentication.
        # @example
        #   clock = Udibo::OAuth2::Clock.new
        #   mfa = Udibo::OAuth2::Identity::MfaService.new(clock: clock)
        #   enrollment = mfa.start_enrollment("sam", issuer: "Example", account_name: "sam")
        #   mfa.confirm_enrollment("sam", Udibo::OAuth2::Identity::Totp.new.code(enrollment[:secret], at: clock.now))
        #   mfa.regenerate_recovery_codes("sam")
        def regenerate_recovery_codes(user)
          row = @store.get(user)
          secret = row && row[:secret]
          raise Error, "mfa_not_enrolled" unless secret

          codes = RecoveryCodes.generate(count: @count)
          raise Error, "mfa_not_enrolled" unless @store.rotate_recovery(user, hashes(codes), expected: secret) == true

          emit("mfa.recovery_codes.regenerated", user_id: user)
          codes
        end

        # Remove factors after a fresh reauthentication.
        # @example
        #   Udibo::OAuth2::Identity::MfaService.new.disable("sam")
        def disable(user)
          @store.disable(user)
          emit("mfa.disabled", user_id: user)
          nil
        end

        private

        def hashes(codes)
          codes.map { |code| RecoveryCodes.digest(code) }.freeze
        end

        def check_limit(user)
          throttle(@limiter, "mfa:verify:#{user}", "mfa.verify.rate_limited", user_id: user)
        end

        def clear_limit(user)
          @limiter.reset("mfa:verify:#{user}")
        rescue StandardError
          # The factor is already spent. Keep the old window until it lapses.
          nil
        end

        def verified(user, method, remaining)
          clear_limit(user)
          emit("mfa.verify.succeeded", user_id: user, method: method, remaining_recovery_codes: remaining)
          { valid: true, method: method, reason: nil, remaining_recovery_codes: remaining }.freeze
        end

        def failed(user, reason)
          emit("mfa.verify.failed", user_id: user, reason: reason)
          { valid: false, method: nil, reason: reason, remaining_recovery_codes: nil }.freeze
        end
      end
    end
  end
end
