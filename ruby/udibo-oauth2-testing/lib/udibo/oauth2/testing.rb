# frozen_string_literal: true

require "udibo/oauth2"

module Udibo
  module OAuth2
    # Deterministic fixtures for application and contract tests.
    module Testing
      # A synchronized clock with separate wall and monotonic readings.
      class ManualClock
        # Begin at an explicit instant.
        # @example
        #   Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0))
        def initialize(now:)
          @origin = now.getutc.freeze
          @elapsed = 0
          @mutex = Mutex.new
        end

        # Reset wall time without moving the monotonic counter.
        # @example
        #   Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0)).set(Time.at(1))
        def set(time)
          @mutex.synchronize { @origin = time.getutc - Rational(@elapsed, 1000) }
          self
        end

        # Advance both readings atomically by nonnegative integer milliseconds.
        # @example
        #   Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0)).advance(milliseconds: 1)
        def advance(milliseconds:)
          raise ArgumentError, "invalid duration" unless milliseconds.is_a?(Integer) && milliseconds >= 0

          @mutex.synchronize { @elapsed += milliseconds }
          self
        end

        # Read the current UTC instant.
        # @example
        #   Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0)).now
        def now
          @mutex.synchronize { @origin + Rational(@elapsed, 1000) }
        end

        # Read elapsed seconds since construction.
        # @example
        #   Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0)).monotonic_seconds
        def monotonic_seconds
          @mutex.synchronize { @elapsed.fdiv(1000) }
        end
      end
    end
  end
end

require_relative "testing/contracts"
require_relative "testing/services"
require_relative "testing/authorization_code"
require_relative "testing/token_contracts"
require_relative "testing/device"
require_relative "testing/device_contract"
require_relative "testing/token"
require_relative "testing/store_contracts"
require_relative "testing/exchange_contracts"
require_relative "testing/identity_contracts"
require_relative "testing/passkey_contracts"
require_relative "testing/auth_request_contracts"
require_relative "testing/session_contracts"
require_relative "testing/identity_sessions"
require_relative "testing/transactions"
require_relative "testing/tenant"
require_relative "testing/memory_server"
require_relative "testing/authenticator"
require_relative "testing/browser_session"
require_relative "testing/tenant_contract"
