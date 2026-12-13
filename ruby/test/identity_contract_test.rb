# frozen_string_literal: true

require_relative "test_helper"
require_relative "../conformance/identity_users"
require "yaml"

class IdentityContractTest < Minitest::Test
  Kit = Udibo::OAuth2::Testing::Contracts
  Id = Udibo::OAuth2::Identity
  Kit.minitest(self, Kit.rate_limit_store { Id::MemoryRateLimitStore.new })
  Kit.minitest(self, Kit.lockout_store { Id::MemoryLockoutStore.new })
  Kit.minitest(self, Kit.mfa_store { Id::MemoryMfaStore.new })
  Kit.minitest(self, Kit.token_flow_store { Id::MemoryTokenFlowStore.new })
  Kit.minitest(self, Kit.otp_store { Id::MemoryOtpStore.new })
  Kit.minitest(self, Kit.identity_user_store { IdentityUsers.new })
end

# Exercise the multi-record branches of the kit against an adapter retaining history.
class HistoricalOtpTest < Minitest::Test
  class History
    def initialize
      @rows = {}
    end

    def create(row)
      @rows[row[:id]] = row
    end

    def find_active(email, purpose)
      @rows.values.select { |row| row.values_at(:email, :purpose) == [email, purpose] }.max_by { |row| row[:created_at_ms] }
    end

    def consume(identifier, now_ms:) # rubocop:disable Naming/PredicateMethod -- contract method
      row = @rows[identifier]
      return false unless row && now_ms < row[:expires_at_ms]

      @rows.delete_if do |_, candidate|
        candidate.values_at(:email, :purpose) == row.values_at(:email, :purpose) &&
          candidate[:created_at_ms] <= row[:created_at_ms]
      end
      !@rows.key?(identifier)
    end

    def invalidate_by_id(identifier)
      @rows.delete(identifier)
    end
  end
  Kit = Udibo::OAuth2::Testing::Contracts
  Kit.minitest(self, Kit.otp_store(one_active_code: false) { History.new })
end
