# frozen_string_literal: true

module Udibo
  module OAuth2
    module Identity
      # Numeric one-time codes bound to a purpose and normalized address. The
      # store's record_attempt must use the same persistence path for unknown
      # ids because verification uses one to equalize missing and live records.
      class EmailOtpService
        include Protection

        # SecureRandom.hex emits lowercase hex, so this same-sized sentinel
        # cannot identify a service-issued code.
        DUMMY_ATTEMPT_ID = "0000000000000000000000000000000G"
        private_constant :DUMMY_ATTEMPT_ID

        # Configure an atomic store and an address limiter shared across requests.
        # Use a cryptographically secure random source. Deterministic sources are for tests only.
        # @example
        #   Udibo::OAuth2::Identity::EmailOtpService.new(digits: 8)
        def initialize(store: MemoryOtpStore.new, digits: 6, max_attempts: 5, ttl_ms: 600_000, clock: Clock.new,
                       rate_limiter: RateLimiter.new(clock: clock), log_only: false, events: nil, random: SecureRandom)
          @random = random
          raise ArgumentError unless [digits, max_attempts, ttl_ms].all? { |n| n.is_a?(Integer) && n.positive? }
          raise ArgumentError if digits > 64 || ![true, false].include?(log_only)

          @store = store
          @clock = clock
          @digits = digits
          @attempts = max_attempts
          @ttl = ttl_ms
          @limiter = rate_limiter
          @log_only = log_only
          @events = events
        end

        # Persist before delivery. A failed delivery invalidates only this code.
        # @example
        #   codes = Udibo::OAuth2::Identity::EmailOtpService.new
        #   codes.request(email: "sam@example.org", purpose: "signin") { |code, deadline, id| code.class }
        def request(email:, purpose:, subject: nil)
          raise ArgumentError, "delivery block required" unless block_given?

          address = Text.email_fold(email)
          throttle(@limiter, "otp:#{purpose}:#{address}", "otp.rate_limited", email: address)
          identifier = @random.hex(16).freeze
          code = Secret.new(@random.random_number(Integer(10**@digits)).to_s.rjust(@digits, "0"))
          now = now_ms
          deadline = now + @ttl
          @store.create({ id: identifier, email: address, purpose: purpose, subject: subject, created_at_ms: now,
                          digest: code_hash(address, purpose, code), expires_at_ms: deadline, max_attempts: @attempts,
                          attempts: 0 })
          begin
            yield code, deadline, identifier
          rescue StandardError
            invalidate_code(identifier)
            raise
          end
          { id: identifier, expires_at_ms: deadline }.freeze
        end

        # Remove the current code for this address and purpose.
        # @example
        #   Udibo::OAuth2::Identity::EmailOtpService.new.invalidate(email: "sam@example.org", purpose: "signin")
        def invalidate(email:, purpose:)
          @store.invalidate(Text.email_fold(email), purpose)
        end

        # Cancel a particular delivery without cancelling a replacement.
        # @example
        #   Udibo::OAuth2::Identity::EmailOtpService.new.invalidate_code("example")
        def invalidate_code(identifier)
          @store.invalidate_by_id(identifier)
        end

        # Reserve an attempt atomically and spend the code before reporting success.
        # @example
        #   codes = Udibo::OAuth2::Identity::EmailOtpService.new
        #   codes.verify(email: "sam@example.org", purpose: "signin", code: Udibo::OAuth2::Secret.new("000000"))
        def verify(email:, purpose:, code:, subject: nil)
          address = Text.email_fold(email)
          submitted = code_hash(address, purpose, code)
          row = @store.find_active(address, purpose)
          unless row && row[:subject] == subject
            @store.record_attempt(DUMMY_ATTEMPT_ID)
            submitted.matches?(submitted.expose)
            return { status: "invalid" }.freeze
          end
          return { status: "expired" }.freeze if now_ms >= row.fetch(:expires_at_ms)

          identifier = row.fetch(:id)
          count = @store.record_attempt(identifier)
          return { status: "invalid" }.freeze unless count.is_a?(Integer) && count.positive?

          limit = row.fetch(:max_attempts)
          if count <= limit && row.fetch(:digest).matches?(submitted.expose)
            success = @store.consume(identifier, now_ms: now_ms) == true
            return { status: success ? "success" : "invalid" }.freeze
          end
          return { status: "invalid" }.freeze if count < limit

          @store.invalidate(address, purpose, expected: identifier)
          { status: "locked" }.freeze
        end

        private

        def now_ms
          (@clock.now.to_r * 1000).floor
        end

        def code_hash(address, purpose, code)
          digits = code.expose.gsub(/[[:space:]]/, "")
          Secret.new(OpenSSL::Digest.digest("SHA256", "#{purpose}\n#{address}\n#{digits}"))
        end
      end
    end
  end
end
