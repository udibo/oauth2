# frozen_string_literal: true

require_relative "test_helper"

class ReplayTest < Minitest::Test
  Kit = Udibo::OAuth2::Testing::Contracts
  Store = Udibo::OAuth2::MemoryDpopReplayStore
  Kit.minitest(self, Kit.dpop_replay_store { Store.new })

  def test_capacity_and_clock
    assert_raises(ArgumentError) { Store.new(max_entries: 0) }
    clock = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(0))
    store = Store.new(max_entries: 2, clock: clock)

    assert store.spend("a", expires_at: Time.at(2))
    assert store.spend("b", expires_at: Time.at(1))
    refute store.spend("c", expires_at: Time.at(3))
    clock.advance(milliseconds: 1000)

    assert store.spend("c", expires_at: Time.at(3))
    refute store.spend("a", expires_at: Time.at(3))
  end
end
