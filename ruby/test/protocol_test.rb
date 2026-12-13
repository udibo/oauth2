# frozen_string_literal: true

require_relative "test_helper"
require "yaml"

class ProtocolTest < Minitest::Test
  OAuth = Udibo::OAuth2

  def test_clocks
    clock = OAuth::Clock.new

    assert_predicate clock.now, :utc?
    assert_operator clock.monotonic_seconds, :<=, clock.monotonic_seconds
    manual = OAuth::Testing::ManualClock.new(now: Time.at(0))
    Array.new(4) { Thread.new { 250.times { manual.advance(milliseconds: 1) } } }.each(&:value)

    assert_equal Time.at(1), manual.now
    assert_in_delta(1.0, manual.monotonic_seconds)
    assert_raises(ArgumentError) { manual.advance(milliseconds: -1) }
  end

  def test_grants
    SharedInputs.vector("grant-type").fetch("cases").each do |row|
      value = row.fetch("value")

      assert_equal row.fetch("valid"), OAuth::GrantType.valid?(value)
      if row.fetch("valid")
        grant = OAuth::GrantType.parse(value)

        assert_equal value, grant.to_s
        assert_equal row.fetch("known"), grant.known?
        assert_equal grant, OAuth::GrantType.parse(value)
        assert_equal grant.hash, OAuth::GrantType.parse(value).hash
        assert_same grant, OAuth::GrantType.parse(value) if grant.known?
      else
        assert_raises(ArgumentError) { OAuth::GrantType.parse(value) }
      end
    end
  end

  def test_expiry
    SharedInputs.spec("expiry").fetch("cases").each do |row|
      now = Time.at(0, row.fetch("now_ms"), :millisecond)
      skew = row.fetch("skew_seconds", 0)
      case row.fetch("kind")
      when "jwt"
        expiry = row.fetch("exp", OAuth::ABSENT)
        actual = OAuth::Expiry.jwt?(now: now, exp: expiry, required: row.fetch("required", true), skew_seconds: skew)
      when "stored"
        expiry = Time.at(0, row.fetch("expires_at_ms"), :millisecond)
        actual = OAuth::Expiry.stored?(now: now, expires_at: expiry, skew_seconds: skew)
      else
        flunk "unknown expiry case"
      end

      assert_equal row.fetch("expired"), actual, row.inspect
    end
  end
end
