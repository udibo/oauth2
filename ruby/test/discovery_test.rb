# frozen_string_literal: true

require_relative "test_helper"

class DiscoveryTest < Minitest::Test
  Cache = Udibo::OAuth2::MemoryDiscoveryCache
  Kit = Udibo::OAuth2::Testing::Contracts
  CASES = Kit.discovery_cache { Cache.new }
  Kit.minitest(self, CASES)

  def test_snapshot_and_expiration
    clock = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(1))
    cache = Cache.new(clock: clock, ttl_ms: 1000, max_entries: 1)
    issuer = "https://example.org"
    first = cache.resolve(issuer) { { "scopes_supported" => ["openid"] } }
    assert_raises(FrozenError) { first.metadata.fetch("scopes_supported").clear }
    assert_same first, cache.resolve("#{issuer}/") { flunk }
    clock.advance(milliseconds: 1000)
    second = cache.resolve(issuer) { {} }

    refute_same first, second
    cache.resolve("https://second.example") { {} }

    assert_nil cache.delete(issuer)
    cache.clear

    assert_nil cache.delete("https://second.example")
    assert_raises(ArgumentError) { Cache.new(ttl_ms: -1) }
    assert_raises(ArgumentError) { Cache.new(max_entries: 0) }
  end

  def test_rspec_adapter
    require "rspec/core"
    group = RSpec.describe("Discovery cache")
    Kit.rspec(group, CASES)

    assert_equal CASES.keys.map { |id| "[contract:#{id}]" }, group.examples.map(&:description)
    assert group.run
  end
end
