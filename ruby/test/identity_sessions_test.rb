# frozen_string_literal: true

require_relative "test_helper"

class IdentitySessionsTest < Minitest::Test
  Kit = Udibo::OAuth2::Testing::Contracts
  class Fixture
    def initialize
      @sessions = {}
      @lock = Mutex.new
    end

    def service = self

    def add_session(owner, row, state)
      @sessions[row.fetch(:id)] = [owner, row, state]
    end

    def live?(id)
      @lock.synchronize { @sessions.fetch(id).last == :live }
    end

    def list_by_user(owner)
      @lock.synchronize do
        @sessions.values.filter_map { |user, row, state| row if owner == user && state == :live }
                 .sort_by { |row| row.fetch(:last_seen_at) }.reverse
      end
    end

    def revoke_all_by_user(owner)
      revoke_others(owner, nil)
    end

    def revoke_others(owner, keep)
      @lock.synchronize do
        @sessions.count do |id, entry|
          next false unless entry.first == owner && id != keep && entry.last == :live

          entry[2] = :revoked
        end
      end
    end
  end
  Kit.minitest(self, Kit.listable_session_service { Fixture.new })
  Kit.minitest(self, Kit.revocable_session_service { Fixture.new })
end
