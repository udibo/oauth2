# frozen_string_literal: true

require_relative "test_helper"

class TokenPolicyTest < Minitest::Test
  Model = Data.define(:id)
  Kit = Udibo::OAuth2::Testing::Contracts
  Policy = Udibo::OAuth2::TokenPolicy
  CLOCK = Udibo::OAuth2::Testing::ManualClock.new(now: Time.at(42))
  OPTIONS = { client: Model.new("app"), user: Model.new("owner"), clock: CLOCK }.freeze
  Kit.minitest(self, Kit.token_policy(**OPTIONS) { Policy.new(clock: CLOCK, refresh_token_max_lifetime: 2_000_000) })
  Kit.minitest(self, Kit.token_generator(**OPTIONS) { Udibo::OAuth2::TokenGenerator.new })

  def test_configuration
    assert_raises(ArgumentError) { Policy.new(refresh_token_max_lifetime: 50) }
    assert_raises(ArgumentError) { Policy.new(access_token_lifetime: nil) }
    assert_raises(ArgumentError) { Policy.new(refresh_token_lifetime: -1) }
    assert_nil Policy.new.refresh_token_family_expires_at(client: OPTIONS[:client], family_created_at: CLOCK.now)
  end
end
